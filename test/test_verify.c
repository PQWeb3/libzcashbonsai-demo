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

/* test_verify.c - KAT regression driver for zpq_verify().
 * Prints one line:
 *     test_libzcashbonsai_verify  ok|fail  (avg X.XXXXXX s)
 * On failure, prints a diagnostic line for each failing vector.
 * Exit code: 0 if all vectors match expectation, 1 otherwise. */

#define _POSIX_C_SOURCE 199309L

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#if defined(_WIN32) && !defined(__MINGW32__) && !defined(__MINGW64__)
#include <windows.h>

#ifndef HAVE_STRUCT_TIMESPEC
#define HAVE_STRUCT_TIMESPEC
struct timespec {
  time_t tv_sec;
  long tv_nsec;
};
#endif

#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC 0
#endif

static int my_clock_gettime(int clk_id, struct timespec *ts) {
  (void)clk_id;
  LARGE_INTEGER freq;
  LARGE_INTEGER counter;

  if (!ts)
    return -1;

  QueryPerformanceFrequency(&freq);
  QueryPerformanceCounter(&counter);

  long long ns = (long long)counter.QuadPart * 1000000000LL / (long long)freq.QuadPart;
  ts->tv_sec = (time_t)(ns / 1000000000LL);
  ts->tv_nsec = (long)(ns % 1000000000LL);

  return 0;
}

#define clock_gettime my_clock_gettime
#endif

#include "../src/zpq_params.h"
#include "../src/zpq_verify.h"
#include "test_verify.h"

static double now_seconds(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int test_libzcashbonsai_verify(void) {
  size_t i;
  size_t fail = 0;
  double sum = 0.0;

  for (i = 0; i < ZPQ_KAT_VERIFY_COUNT; i++) {
    const zpq_kat_verify_t *v = &ZPQ_KAT_VERIFY[i];
    bool ok, expected;
    double t0, t1;

    expected = (v->valid != 0);
    t0 = now_seconds();
    ok = zpq_verify(v->public_key, v->public_key_len, v->message, v->message_len, v->context, v->context_len,
                    v->signature, v->signature_len);
    t1 = now_seconds();

    sum += (t1 - t0);
    if (ok != expected) {
      printf("  [%zu] FAIL: expected=%s got=%s\n", i, expected ? "valid" : "invalid", ok ? "valid" : "invalid");
      fail++;
    }
  }

  if (ZPQ_KAT_VERIFY_COUNT == 0) {
    printf("test_libzcashbonsai_verify...  fail  (no vectors)\n");
    return 1;
  }

  printf("test_libzcashbonsai_verify...  %s  (avg %.6f s)\n", (fail == 0) ? "ok" : "fail",
         sum / (double)ZPQ_KAT_VERIFY_COUNT);

  return (fail == 0) ? 0 : 1;
}

int main(void) { return test_libzcashbonsai_verify(); }