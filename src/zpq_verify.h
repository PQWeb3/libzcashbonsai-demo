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

/* zpq_verify.h - Public interface for zpq_verify.c.
 * Strict C99, no compiler extensions. Include from C or C++. */
#ifndef ZPQ_VERIFY_H
#define ZPQ_VERIFY_H

#include "zpq_params.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Verifies a signature against a given public key, message, and context.
 *
 * @param public_key    Pointer to ZPQ_PUBLIC_KEY_BYTES (40) bytes
 *                      (pk_seed || pk_root).
 * @param pk_len        Must equal ZPQ_PUBLIC_KEY_BYTES.
 * @param message       Pointer to message_len bytes; may be NULL only if
 *                      message_len == 0.
 * @param message_len   Arbitrary length.
 * @param context       Pointer to context_len bytes; may be NULL only if
 *                      context_len == 0.
 * @param context_len   Must be <= ZPQ_MAX_CONTEXT_BYTES (255).
 * @param signature     Pointer to ZPQ_SIGNATURE_BYTES (7812) bytes.
 * @param signature_len Must equal ZPQ_SIGNATURE_BYTES.
 *
 * @return true if and only if the signature is valid for the given public
 *         key, message, and context.
 *
 * No heap allocation is performed; all state is on the stack
 * (arena 56 x 20 = 1120 bytes + hash state).
 */
bool zpq_verify(const uint8_t *public_key, size_t pk_len, const uint8_t *message, size_t message_len,
                const uint8_t *context, size_t context_len, const uint8_t *signature, size_t signature_len);

#ifdef __cplusplus
}
#endif

#endif /* ZPQ_VERIFY_H */