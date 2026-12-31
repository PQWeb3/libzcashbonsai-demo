/* SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 PQWeb3
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *        http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/* zpq_verify.c - Strict C99, portable across MSVC/Clang/GCC/bare-metal.
 * Single external symbol: zpq_verify().
 * Depends on zpq_params.h (protocol constants) and blake2.h
 * (blake2b_init_personal / blake2s_init_personal). */
#include "zpq_verify.h"
#include "blake2/blake2.h"
#include "zpq_params.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ---------- Address kinds ---------- */
enum {
  ZPQ_KIND_WOTS_CHAIN = 0,
  ZPQ_KIND_WOTS_PUBKEY = 1,
  ZPQ_KIND_TREE = 2,
  ZPQ_KIND_FORS = 3,
  ZPQ_KIND_FORS_ROOTS = 4
};

/* ---------- Stack arena ---------- */
#define ZPQ_ARENA_WORK_NODES ZPQ_WOTS_CHAINS       /* 53 */
#define ZPQ_ARENA_NODES (ZPQ_ARENA_WORK_NODES + 3) /* 56 */

/* ---------- Small helpers ---------- */
static void zpq_put_u64_be(uint8_t *dst, uint64_t v) {
  int k;
  for (k = 0; k < 8; k++)
    dst[k] = (uint8_t)(v >> (56 - 8 * k));
}

static void zpq_put_u32_be(uint8_t *dst, uint32_t v) {
  dst[0] = (uint8_t)(v >> 24);
  dst[1] = (uint8_t)(v >> 16);
  dst[2] = (uint8_t)(v >> 8);
  dst[3] = (uint8_t)(v);
}

static unsigned zpq_get_bit(const uint8_t *buf, size_t bit) { return (unsigned)((buf[bit / 8] >> (7 - bit % 8)) & 1u); }

/* Build the 22-byte address prefix: preserve a[0] (layer); only clear
 * a[1..21].
 * Layout: a[0]=layer, a[1..8]=tree (BE64), a[9]=kind, a[10..13]=leaf (BE32).
 * Callers set a[0] first, then a[14..17]/a[18..21] (height/index or
 * chain/step). */
static void zpq_addr_prefix(uint8_t a[22], uint32_t tree, uint8_t kind, uint32_t leaf) {
  memset(a + 1, 0, 21);
  zpq_put_u64_be(a + 1, (uint64_t)tree);
  a[9] = kind;
  zpq_put_u32_be(a + 10, leaf);
}

/* f: BLAKE2s(addr || value), take first ZPQ_N bytes. */
static void zpq_hash_f(const blake2s_state *base, const uint8_t *addr, size_t addr_len, const uint8_t *d0,
                       const uint8_t *d1, size_t d_len, uint8_t *out) {
  blake2s_state s = *base;
  uint8_t digest[32];
  blake2s_update(&s, addr, addr_len);
  blake2s_update(&s, d0, d_len);
  if (d1 != NULL)
    blake2s_update(&s, d1, d_len);
  blake2s_final(&s, digest, sizeof digest);
  memcpy(out, digest, ZPQ_N);
}

/* t: BLAKE2b(addr || list[count]), take first ZPQ_N bytes. */
static void zpq_hash_t(const blake2b_state *base, const uint8_t *addr, size_t addr_len, const uint8_t *list,
                       size_t count, uint8_t *out) {
  blake2b_state s = *base;
  uint8_t digest[64];
  size_t i;
  blake2b_update(&s, addr, addr_len);
  for (i = 0; i < count; i++)
    blake2b_update(&s, list + i * ZPQ_N, ZPQ_N);
  blake2b_final(&s, digest, sizeof digest);
  memcpy(out, digest, ZPQ_N);
}

bool zpq_verify(const uint8_t *public_key, size_t pk_len, const uint8_t *message, size_t message_len,
                const uint8_t *context, size_t context_len, const uint8_t *signature, size_t signature_len) {
  /* ---------- Stack arena ---------- */
  uint8_t arena[ZPQ_ARENA_NODES * ZPQ_N];
  uint8_t *work = arena;
  uint8_t *signed_n = arena + ZPQ_ARENA_WORK_NODES * ZPQ_N;
  uint8_t *leaf_n = arena + (ZPQ_ARENA_WORK_NODES + 1) * ZPQ_N;
  uint8_t *random_n = arena + (ZPQ_ARENA_WORK_NODES + 2) * ZPQ_N;

  uint8_t pk_seed[ZPQ_N];
  blake2s_state b2s;
  blake2b_state b2b;
  const uint8_t *sig_p;

  uint32_t fors_leaves[ZPQ_FORS_TREES];
  uint32_t index;
  uint8_t inner[64], hash[64], hdr[2];
  size_t t, layer, h;

  /* ---------- Argument checks ---------- */
  if (pk_len != ZPQ_PUBLIC_KEY_BYTES || context_len > ZPQ_MAX_CONTEXT_BYTES || signature_len != ZPQ_SIGNATURE_BYTES)
    return false;
  if ((message == NULL && message_len != 0) || (context == NULL && context_len != 0))
    return false;

  /* ---------- Pre-initialized hash states ---------- */
  memcpy(pk_seed, public_key, ZPQ_N);
  {
    uint8_t pad_s[64] = {0};
    uint8_t pad_b[128] = {0};
    memcpy(pad_s, pk_seed, ZPQ_N);
    memcpy(pad_b, pk_seed, ZPQ_N);
    if (blake2s_init(&b2s, 32) != 0)
      return false;
    blake2s_update(&b2s, pad_s, sizeof pad_s);
    if (blake2b_init(&b2b, 64) != 0)
      return false;
    blake2b_update(&b2b, pad_b, sizeof pad_b);
  }

  /* ---------- Signature reader ---------- */
  sig_p = signature;

  memcpy(random_n, sig_p, ZPQ_N);
  sig_p += ZPQ_N;

  /* ---------- Message hash: personalized BLAKE2b-512 ---------- */
  hdr[0] = 0;
  hdr[1] = (uint8_t)context_len;

  {
    blake2b_state s;
    if (blake2b_init_personal(&s, (size_t)64, ZPQ_MESSAGE_PERSONALIZATION) != 0)
      return false;
    blake2b_update(&s, random_n, ZPQ_N);
    blake2b_update(&s, public_key, ZPQ_PUBLIC_KEY_BYTES);
    blake2b_update(&s, hdr, 2);
    blake2b_update(&s, context, context_len);
    blake2b_update(&s, message, message_len);
    blake2b_final(&s, inner, (size_t)64);
  }
  {
    blake2b_state s;
    if (blake2b_init_personal(&s, (size_t)64, ZPQ_DIGEST_PERSONALIZATION) != 0)
      return false;
    blake2b_update(&s, random_n, ZPQ_N);
    blake2b_update(&s, public_key, ZPQ_N);
    blake2b_update(&s, inner, 64);
    blake2b_final(&s, hash, (size_t)64);
  }

  /* ---------- Extract FORS leaf indices: 18 x 10 bits ---------- */
  for (t = 0; t < ZPQ_FORS_TREES; t++) {
    uint32_t v = 0;
    size_t base = t * ZPQ_FORS_HEIGHT;
    size_t i;
    for (i = 0; i < ZPQ_FORS_HEIGHT; i++)
      v = (v << 1) | zpq_get_bit(hash, base + i);
    fors_leaves[t] = v;
  }

  /* ---------- Extract 32-bit index ---------- */
  {
    uint32_t v = 0;
    size_t base = (size_t)ZPQ_FORS_TREES * ZPQ_FORS_HEIGHT;
    size_t i;
    for (i = 0; i < ZPQ_TOTAL_HEIGHT; i++)
      v = (v << 1) | zpq_get_bit(hash, base + i);
    index = v;
  }

  /* ZPQ_GRIND_BITS == 0: grind is always 0, no check needed. */

  /* ---------- FORS: work[] holds roots[18] ---------- */
  {
    uint32_t fors_tree_id = index >> ZPQ_HEIGHTS[0];
    uint32_t pos_leaf = index & ((1u << ZPQ_HEIGHTS[0]) - 1u);
    uint8_t a[22];

    for (t = 0; t < ZPQ_FORS_TREES; t++) {
      uint32_t first = (uint32_t)t << ZPQ_FORS_HEIGHT;
      uint32_t idx = first + fors_leaves[t];
      uint8_t secret[ZPQ_N], node[ZPQ_N], sibling[ZPQ_N], pair[2 * ZPQ_N];
      const uint8_t *path;

      memcpy(secret, sig_p, ZPQ_N);
      sig_p += ZPQ_N;

      a[0] = 0;
      zpq_addr_prefix(a, fors_tree_id, ZPQ_KIND_FORS, pos_leaf);
      zpq_put_u32_be(a + 18, idx);
      zpq_hash_f(&b2s, a, 22, secret, NULL, ZPQ_N, node);

      path = sig_p;
      sig_p += ZPQ_FORS_HEIGHT * ZPQ_N;

      for (h = 1; h <= ZPQ_FORS_HEIGHT; h++) {
        uint32_t cur = idx >> (uint32_t)h;
        memcpy(sibling, path + (h - 1) * ZPQ_N, ZPQ_N);
        if (((idx >> (h - 1)) & 1u) == 0) {
          memcpy(pair, node, ZPQ_N);
          memcpy(pair + ZPQ_N, sibling, ZPQ_N);
        } else {
          memcpy(pair, sibling, ZPQ_N);
          memcpy(pair + ZPQ_N, node, ZPQ_N);
        }
        a[0] = 0;
        zpq_addr_prefix(a, fors_tree_id, ZPQ_KIND_FORS, pos_leaf);
        zpq_put_u32_be(a + 14, (uint32_t)h);
        zpq_put_u32_be(a + 18, cur);
        zpq_hash_f(&b2s, a, 22, pair, pair + ZPQ_N, ZPQ_N, node);
      }
      memcpy(work + t * ZPQ_N, node, ZPQ_N);
    }

    a[0] = 0;
    zpq_addr_prefix(a, fors_tree_id, ZPQ_KIND_FORS_ROOTS, pos_leaf);
    zpq_hash_t(&b2b, a, 22, work, ZPQ_FORS_TREES, signed_n);
  }

  /* ---------- WOTS + Merkle, per layer ---------- */
  for (layer = 0; layer < 3; layer++) {
    uint32_t height = (uint32_t)ZPQ_HEIGHTS[layer];
    uint32_t p_leaf = index & ((1u << height) - 1u);
    uint32_t p_tree = index >> height;
    const uint8_t *counter;
    bool clear;
    uint32_t digits[ZPQ_WOTS_CHAINS];
    uint32_t dsum;
    uint8_t a[22];
    size_t c;
    uint32_t step;

    counter = sig_p;
    sig_p += ZPQ_WOTS_COUNTER_BYTES;

    /* ---------- WOTS digits ---------- */
    {
      uint8_t block[64];
      uint8_t digest[32];
      blake2s_state s;

      memset(block, 0, sizeof block);
      memcpy(block, pk_seed, ZPQ_N);
      a[0] = (uint8_t)layer;
      zpq_addr_prefix(a, p_tree, ZPQ_KIND_WOTS_CHAIN, p_leaf);
      memcpy(block + 20, a, 22);
      memcpy(block + 42, signed_n, 20);
      memcpy(block + 62, counter, 2);

      if (blake2s_init_personal(&s, (size_t)32, ZPQ_WOTS_PERSONALIZATION) != 0)
        return false;
      blake2s_update(&s, block, 64);
      blake2s_update(&s, counter + 2, 2);
      blake2s_final(&s, digest, (size_t)32);

      clear = ((digest[0] >> 7) & 1u) == 0;

      for (c = 0; c < ZPQ_WOTS_CHAINS; c++) {
        uint32_t v = 0;
        size_t base = ZPQ_WOTS_LEADING_ZERO_BITS + c * ZPQ_WOTS_DIGIT_BITS;
        size_t i;
        for (i = 0; i < ZPQ_WOTS_DIGIT_BITS; i++)
          v = (v << 1) | zpq_get_bit(digest, base + i);
        digits[c] = v;
      }
    }

    dsum = 0;
    for (c = 0; c < ZPQ_WOTS_CHAINS; c++)
      dsum += digits[c];
    if (!clear || dsum != ZPQ_WOTS_DIGIT_SUM)
      return false;

    /* ---------- WOTS chains -> work[0..53) ---------- */
    for (c = 0; c < ZPQ_WOTS_CHAINS; c++) {
      uint8_t v[ZPQ_N];
      memcpy(v, sig_p, ZPQ_N);
      sig_p += ZPQ_N;

      for (step = digits[c]; step < ZPQ_WOTS_MAX_DIGIT; step++) {
        a[0] = (uint8_t)layer;
        zpq_addr_prefix(a, p_tree, ZPQ_KIND_WOTS_CHAIN, p_leaf);
        zpq_put_u32_be(a + 14, (uint32_t)c);
        zpq_put_u32_be(a + 18, step);
        zpq_hash_f(&b2s, a, 22, v, NULL, ZPQ_N, v);
      }
      memcpy(work + c * ZPQ_N, v, ZPQ_N);
    }

    /* leaf = t(WotsPubkey, endpoints[53]) */
    a[0] = (uint8_t)layer;
    zpq_addr_prefix(a, p_tree, ZPQ_KIND_WOTS_PUBKEY, p_leaf);
    zpq_hash_t(&b2b, a, 22, work, ZPQ_WOTS_CHAINS, leaf_n);

    /* ---------- Merkle fold ---------- */
    {
      const uint8_t *path = sig_p;
      uint8_t node[ZPQ_N], sibling[ZPQ_N], pair[2 * ZPQ_N];
      uint32_t cur = p_leaf;

      sig_p += (size_t)height * ZPQ_N;
      memcpy(node, leaf_n, ZPQ_N);

      for (h = 1; h <= (size_t)height; h++) {
        memcpy(sibling, path + (h - 1) * ZPQ_N, ZPQ_N);
        if ((cur & 1u) == 0) {
          memcpy(pair, node, ZPQ_N);
          memcpy(pair + ZPQ_N, sibling, ZPQ_N);
        } else {
          memcpy(pair, sibling, ZPQ_N);
          memcpy(pair + ZPQ_N, node, ZPQ_N);
        }
        cur >>= 1;

        a[0] = (uint8_t)layer;
        zpq_addr_prefix(a, p_tree, ZPQ_KIND_TREE, 0);
        zpq_put_u32_be(a + 14, (uint32_t)h);
        zpq_put_u32_be(a + 18, cur);
        zpq_hash_f(&b2s, a, 22, pair, pair + ZPQ_N, ZPQ_N, node);
      }
      memcpy(signed_n, node, ZPQ_N);
    }

    index = p_tree;
  }

  return memcmp(signed_n, public_key + ZPQ_N, ZPQ_N) == 0;
}