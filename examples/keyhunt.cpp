#include <sys/random.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <iostream>
#include <mutex>
#include <sstream>
#include <thread>
#include <vector>

#include "base58.h"
#include "hash.h"
#include "secp256k1.h"
#include "uint256.h"
#include "util/strencodings.h"

// libsecp256k1 internal headers: used to batch-generate public keys with a
// single field inversion per batch instead of one per key.
extern "C" {
#include "int128_impl.h"
#include "field_impl.h"
#include "group_impl.h"
}

secp256k1_context *ctx;

typedef uint256 seckey;

// Number of public keys generated per batch (one field inversion).
static constexpr size_t BATCH = 1024;

// Fill buf with len bytes from the kernel CSPRNG, retrying short reads and
// EINTR.  Returns false on failure.
static bool fill_random(unsigned char *buf, size_t len) {
	size_t done = 0;
	while (done < len) {
		ssize_t n = getrandom(buf + done, len - done, 0);
		if (n < 0) {
			if (errno == EINTR) continue;
			return false;
		}
		done += static_cast<size_t>(n);
	}
	return true;
}

seckey seckey_from_num(std::uint64_t x) {
	seckey k;
	std::fill(k.begin(), k.end(), 0);
	for (int i = 0; x && i < k.size(); i++) {
		k.data()[i] = x & 0xff;
		x >>= 8;
	}
	std::reverse(k.begin(), k.end());
	return k;
}

std::string address(const secp256k1_pubkey &pk) {
	std::array<unsigned char, 33> compressed_pubkey;
	size_t compressed_pubkey_len = compressed_pubkey.size();
	secp256k1_ec_pubkey_serialize(ctx, compressed_pubkey.data(),
				      &compressed_pubkey_len, &pk,
				      SECP256K1_EC_COMPRESSED);

	std::array<unsigned char, 21> keyhash;
	keyhash[0] = 0x00;
	CHash160()
	    .Write(compressed_pubkey)
	    .Finalize(Span(keyhash.begin() + 1, keyhash.end()));
	return EncodeBase58Check(keyhash);
}

std::string wif(const seckey &k) {
	std::array<unsigned char, 34> rawkey;
	rawkey[0] = 0x80;
	rawkey[rawkey.size() - 1] = 0x01;
	std::copy(k.begin(), k.end(), rawkey.data() + 1);
	return EncodeBase58Check(rawkey);
}

void describe_key(const seckey &k) {
	secp256k1_pubkey pk;
	if (!secp256k1_ec_pubkey_create(ctx, &pk, k.data())) {
		return;
	}
	std::cout << "priv key: " << HexStr(k) << "\n"
		  << "wif: " << wif(k) << "\n"
		  << "address: " << address(pk) << std::endl;
}

bool khash_equal(Span<unsigned char> s1, Span<unsigned char> s2) {
	size_t n = s1.size();
	if (n != s2.size()) return false;
	for (size_t i = 0; i < n; i++)
		if (s1[i] != s2[i]) return false;
	return true;
}

seckey &operator++(seckey &k) {
	int carry = 1;
	for (int i = k.size() - 1; i >= 0 && carry; i--) {
		k.data()[i] += carry;
		carry = k.data()[i] ? 0 : 1;
	}
	return k;
}
seckey &operator+=(seckey &k, int x) {
	for (int i = k.size() - 1; i >= 0 && x; i--) {
		x += k.data()[i];
		k.data()[i] = x & 0xff;
		x >>= 8;
	}
	return k;
}

bool operator==(const seckey &k1, const seckey &k2) {
	for (int i = 0; i < k1.size(); i++)
		if (k1.data()[i] != k2.data()[i]) return false;
	return true;
}

void build_masks(seckey &mask, int bits) {
	for (int i = mask.size() - 1; i >= 0; i--) {
		unsigned char val = 0;
		if (bits >= 8) {
			val = 0xff;
			bits -= 8;
		} else if (bits == 0) {
			val = 0x00;
		} else {
			val = (1 << (bits)) - 1;
			bits = 0;
		}
		mask.data()[i] = val;
	}
}

auto read_puzzle(std::string fname) {
	std::ifstream ifs(fname);
	std::vector<std::string> v;
	std::string s;
	while (ifs >> s) {
		v.push_back(s);
	}
	return v;
}

void show_help() {
	std::cerr << "Usage:"
		  << " keyhunt num_puzze [num_threads]\n"
		  << "  num_puzze is a 0-based index: 0 selects puzzle #1, "
		     "19 selects puzzle #20, ..." << std::endl;
}

std::mutex write_solution;
// Read by every worker thread on every iteration and written by the thread
// that finds the key, so it must be atomic (a plain bool is a data race / UB).
std::atomic<bool> solution_found{false};
seckey solution;
size_t global_iteration;

std::string thread_log(int thread_idx) {
	std::stringstream s;

	time_t t = time(NULL);
	struct tm gm;
	std::array<char, 256> buff;
	// gmtime() returns a pointer to a shared static buffer and is not
	// thread-safe; gmtime_r() writes into caller-provided storage.
	if (gmtime_r(&t, &gm) != nullptr) {
		strftime(buff.data(), buff.size(), "%F %T", &gm);
	} else {
		buff[0] = '\0';
	}

	s << "[" << buff.data() << "] "
	  << "thread " << thread_idx << ": ";
	return s.str();
}

seckey apply_mask(seckey mask, seckey kinit) {
	seckey mask2 = mask;
	++mask2;  // mask2 = 1+ mask, eg. if mask=0xff, then mask2=0x0100
	seckey k;

	std::transform(kinit.begin(), kinit.end(), mask.begin(), k.begin(),
		       [](unsigned char a, unsigned char b) { return a & b; });
	std::transform(k.begin(), k.end(), mask2.begin(), k.begin(),
		       [](unsigned char a, unsigned char b) { return a | b; });
	return k;
}

// Decode a 33-byte compressed public key into an affine curve point.
// Returns 0 if the x coordinate is not a valid field element.
static int kh_parse(secp256k1_ge *g, const unsigned char *p) {
	secp256k1_fe x;
	if (!secp256k1_fe_set_b32_limit(&x, p + 1)) return 0;
	return secp256k1_ge_set_xo_var(g, &x, p[0] & 1);
}

// Encode an affine curve point as a 33-byte compressed public key
// (0x02/0x03 prefix from the parity of y, followed by x).
static void kh_serialize(unsigned char *p, const secp256k1_ge *g) {
	secp256k1_fe x = g->x, y = g->y;
	secp256k1_fe_normalize_var(&x);
	secp256k1_fe_normalize_var(&y);
	p[0] = secp256k1_fe_is_odd(&y) ? 0x03 : 0x02;
	secp256k1_fe_get_b32(p + 1, &x);
}

// Generate n consecutive compressed public keys:
//   out[33*j] = serialize(start + j*step)  for j = 0 .. n-1
// and, if next33 is not null, the key after the batch in next33.
// The points are accumulated in Jacobian coordinates and converted to affine
// in one go, so the whole batch costs a single field inversion instead of one
// inversion per key.  Returns 0 if a public key could not be parsed.
static int kh_batch_points(const unsigned char *start33,
			   const unsigned char *step33, size_t n,
			   unsigned char *out, unsigned char *next33) {
	secp256k1_ge g0, gstep;
	if (n == 0) return 1;
	if (!kh_parse(&g0, start33)) return 0;
	if (!kh_parse(&gstep, step33)) return 0;

	std::vector<secp256k1_gej> pts(n);
	std::vector<secp256k1_ge> ge(n);

	secp256k1_gej_set_ge(&pts[0], &g0);
	for (size_t j = 1; j < n; j++)
		secp256k1_gej_add_ge_var(&pts[j], &pts[j - 1], &gstep, nullptr);

	secp256k1_ge_set_all_gej_var(ge.data(), pts.data(), n);

	for (size_t j = 0; j < n; j++)
		kh_serialize(out + 33 * j, &ge[j]);

	if (next33) {
		secp256k1_gej next;
		secp256k1_ge gnext;
		secp256k1_gej_add_ge_var(&next, &pts[n - 1], &gstep, nullptr);
		secp256k1_ge_set_gej_var(&gnext, &next);
		kh_serialize(next33, &gnext);
	}
	return 1;
}

// Serialize a public key to the 33-byte compressed form used for hashing.
static void serialize_pubkey(const secp256k1_pubkey &pk,
			     unsigned char out[33]) {
	size_t len = 33;
	secp256k1_ec_pubkey_serialize(ctx, out, &len, &pk,
				      SECP256K1_EC_COMPRESSED);
}

// Scan the range [2^bits, 2^(bits+1)-1] starting from a random phase.
// Public keys are produced BATCH at a time; a hit at batch index j means the
// private key is k + j, where k is the key at the start of that batch.
void solve(seckey mask, seckey kinit,
	   std::vector<unsigned char> target_keyhash, int bits,
	   int thread_idx) {
	seckey range_lo = mask;  // lower bound of the range, 2^bits
	++range_lo;
	seckey hi;
	build_masks(hi, bits + 1);

	// Random phase inside the range; the scan wraps to range_lo (not back to
	// this phase), exactly like the per-key version did.
	seckey k = apply_mask(mask, kinit);

	// start33 = k*G
	secp256k1_pubkey pk;
	if (!secp256k1_ec_pubkey_create(ctx, &pk, k.data())) abort();
	unsigned char start33[33];
	serialize_pubkey(pk, start33);

	// step33 = 1*G
	seckey one;
	std::fill(one.begin(), one.end(), 0);
	one.data()[one.size() - 1] = 1;
	if (!secp256k1_ec_pubkey_create(ctx, &pk, one.data())) abort();
	unsigned char step33[33];
	serialize_pubkey(pk, step33);

	std::vector<unsigned char> out(BATCH * 33);
	unsigned char next33[33];
	std::array<unsigned char, 21> keyhash;
	keyhash[0] = 0x00;
	CHash160 hasher;

	const size_t log_step = 1000000;
	size_t local_count = 0;
	size_t next_log = log_step;

	while (!solution_found.load(std::memory_order_relaxed)) {
		if (!kh_batch_points(start33, step33, BATCH, out.data(),
				     next33))
			abort();

		for (size_t j = 0; j < BATCH; j++) {
			hasher.Reset()
			    .Write(Span<const unsigned char>(out.data() + 33 * j,
							     33))
			    .Finalize(Span(keyhash.begin() + 1, keyhash.end()));

			if (khash_equal(keyhash, target_keyhash)) {
				seckey found = k;
				found += (int)j;
				std::lock_guard<std::mutex> guard(write_solution);
				std::cout << thread_log(thread_idx)
					  << "found key!\n";
				solution = found;
				solution_found.store(true,
						     std::memory_order_relaxed);
				return;
			}
		}

		k += (int)BATCH;
		if (hi < k) {
			// Wrap to the start of the range, like the original code.
			k = range_lo;
			if (!secp256k1_ec_pubkey_create(ctx, &pk, k.data()))
				abort();
			serialize_pubkey(pk, start33);
		} else {
			std::copy(next33, next33 + 33, start33);
		}

		local_count += BATCH;
		if (local_count >= next_log) {
			next_log += log_step;
			std::lock_guard<std::mutex> guard(write_solution);
			global_iteration++;
			std::cout << thread_log(thread_idx) << "iteration "
				  << global_iteration << "M, key " << HexStr(k)
				  << std::endl;
		}
	}
}

int main(int argc, char *argv[]) {
	// initialize cryptographic libraries
	seckey randomize;
	if (!fill_random(randomize.data(), randomize.size())) {
		std::cerr << "panic: getrandom failed" << std::endl;
		return 1;
	}

	ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
	if (!secp256k1_context_randomize(ctx, randomize.data())) {
		std::cerr << "Failed to inizialize libsecp256k1" << std::endl;
		return 1;
	}

	if (argc < 2 || argc > 3) {
		show_help();
		return 1;
	}

	auto puzzle = read_puzzle("puzzle.txt");
	if (puzzle.empty()) {
		std::cerr << "panic: could not read puzzle.txt" << std::endl;
		return 1;
	}

	int32_t npuzzle;
	if (!ParseInt32(argv[1], &npuzzle) || npuzzle < 0 ||
	    static_cast<size_t>(npuzzle) >= puzzle.size()) {
		std::cerr << "panic: puzzle index must be an integer in range 0.."
			  << puzzle.size() - 1 << std::endl;
		return 1;
	}

	int32_t num_threads = 1;
	if (argc == 3 &&
	    (!ParseInt32(argv[2], &num_threads) || num_threads < 1)) {
		std::cerr << "panic: num_threads must be a positive integer"
			  << std::endl;
		return 1;
	}

	std::string target_address = puzzle[npuzzle];

	std::cout << "solving puzzle: " << target_address << "\n"
		  << "num bits: " << npuzzle << std::endl;

	std::vector<unsigned char> target_keyhash(21);
	if (!DecodeBase58Check(target_address, target_keyhash,
			       target_keyhash.size())) {
		std::cerr << "panic: could not decode address to keyhash"
			  << std::endl;
		return 1;
	}

	seckey keymask;
	build_masks(keymask, npuzzle);

	solution_found.store(false, std::memory_order_relaxed);
	std::vector<std::thread> t(num_threads);
	for (int i = 0; i < num_threads; i++) {
		seckey kinit;  // initial key is different for every thread
		if (!fill_random(kinit.data(), kinit.size())) {
			std::cerr << "panic: getrandom failed" << std::endl;
			solution_found.store(true, std::memory_order_relaxed);
			for (int j = 0; j < i; j++) t[j].join();
			return 1;
		}
		t[i] = std::thread(solve, keymask, kinit, target_keyhash, npuzzle,
				   i);
	}
	for (int i = 0; i < num_threads; i++) t[i].join();
	if (!solution_found.load(std::memory_order_relaxed)) {
		std::cerr << "panic: no solution found" << std::endl;
		return 1;
	}
	describe_key(solution);
	return 0;
}
