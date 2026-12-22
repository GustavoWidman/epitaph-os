// The loops of media codecs, which compilers turn into Advanced SIMD:
// clamping, sums of absolute differences, averages, products by one
// element, rounding shifts and half precision. Both architectures write
// the same bytes.
typedef __INT8_TYPE__ int8_t;
typedef __INT16_TYPE__ int16_t;
typedef __INT32_TYPE__ int32_t;
typedef __UINT8_TYPE__ uint8_t;
typedef __UINT16_TYPE__ uint16_t;
typedef __UINT32_TYPE__ uint32_t;
typedef __UINT64_TYPE__ uint64_t;

extern long write(int, const void *, unsigned long);

#define COUNT 1024
#define LOOP __attribute__((noinline)) static void

static volatile uint64_t seed = 0x9e3779b97f4a7c15;
static int16_t a16[COUNT], b16[COUNT], o16[COUNT];
static int32_t a32[COUNT], o32[COUNT];
static uint8_t a8[COUNT], b8[COUNT], o8[COUNT];
static float f32[COUNT], of32[COUNT];

LOOP clamp_bytes(uint8_t *restrict o, const int16_t *restrict a) {
    for (int i = 0; i < COUNT; i++)
        o[i] = a[i] < 0 ? 0 : a[i] > 255 ? 255 : a[i];
}

LOOP clamp_halves(int16_t *restrict o, const int32_t *restrict a) {
    for (int i = 0; i < COUNT; i++)
        o[i] = a[i] < -32768 ? -32768 : a[i] > 32767 ? 32767 : a[i];
}

LOOP clamp_unsigned(uint8_t *restrict o, const uint16_t *restrict a) {
    for (int i = 0; i < COUNT; i++)
        o[i] = a[i] > 255 ? 255 : a[i];
}

LOOP difference(uint32_t *restrict o, const uint8_t *restrict a,
                const uint8_t *restrict b) {
    uint32_t sum = 0;
    for (int i = 0; i < COUNT; i++)
        sum += __builtin_abs(a[i] - b[i]);
    *o = sum;
}

LOOP distances(uint8_t *restrict o, const int8_t *restrict a,
               const int8_t *restrict b) {
    for (int i = 0; i < COUNT; i++)
        o[i] = a[i] > b[i] ? a[i] - b[i] : b[i] - a[i];
}

LOOP rounded_average(uint8_t *restrict o, const uint8_t *restrict a,
                     const uint8_t *restrict b) {
    for (int i = 0; i < COUNT; i++)
        o[i] = (a[i] + b[i] + 1) >> 1;
}

LOOP average(int16_t *restrict o, const int16_t *restrict a,
             const int16_t *restrict b) {
    for (int i = 0; i < COUNT; i++)
        o[i] = (a[i] + b[i]) >> 1;
}

LOOP saturating_difference(uint8_t *restrict o, const uint8_t *restrict a,
                           const uint8_t *restrict b) {
    for (int i = 0; i < COUNT; i++)
        o[i] = a[i] > b[i] ? a[i] - b[i] : 0;
}

typedef int16_t halves __attribute__((vector_size(8)));
typedef uint16_t unsigned_halves __attribute__((vector_size(8)));
typedef int32_t words __attribute__((vector_size(16)));
typedef uint32_t unsigned_words __attribute__((vector_size(16)));
#define ELEMENT(v, n) __builtin_shufflevector(v, v, n, n, n, n)
#define SIGNED(v) __builtin_convertvector(v, words)
#define UNSIGNED(v) __builtin_convertvector(v, unsigned_words)

// Every factor is one element of a vector, so each product is by element.
LOOP by_element(int32_t *restrict o, const int16_t *restrict a,
                const int16_t *restrict k) {
    halves factors;
    __builtin_memcpy(&factors, k, sizeof factors);
    for (int i = 0; i + 4 <= COUNT; i += 4) {
        halves v;
        words sum;
        __builtin_memcpy(&v, a + i, sizeof v);
        __builtin_memcpy(&sum, o + i, sizeof sum);
        sum += SIGNED(v) * SIGNED(ELEMENT(factors, 1));
        sum -= SIGNED(v) * SIGNED(ELEMENT(factors, 2));
        sum += (words)(UNSIGNED((unsigned_halves)v) *
                       UNSIGNED((unsigned_halves)ELEMENT(factors, 3)));
        sum ^= SIGNED(v) * SIGNED(ELEMENT(factors, 0));
        __builtin_memcpy(o + i, &sum, sizeof sum);
    }
}

LOOP scale(float *restrict o, const float *restrict a, float k) {
    for (int i = 0; i < COUNT; i++)
        o[i] = a[i] * k;
}

LOOP round_shift(uint8_t *restrict o, const int16_t *restrict a) {
    for (int i = 0; i < COUNT; i++) {
        int v = (a[i] + 32) >> 6;
        o[i] = v < 0 ? 0 : v > 255 ? 255 : v;
    }
}

#ifdef __aarch64__
typedef __fp16 half;
LOOP to_half(half *restrict o, const float *restrict a) {
    for (int i = 0; i < COUNT; i++)
        o[i] = a[i];
}
LOOP from_half(float *restrict o, const half *restrict a) {
    for (int i = 0; i < COUNT; i++)
        o[i] = a[i];
}
#else
// The other side computes the same halves with integers: every input here
// is an integer of at most 15 bits over 16, so only rounding to nearest
// even of a normal number is needed.
typedef uint16_t half;
LOOP to_half(half *restrict o, const float *restrict a) {
    for (int i = 0; i < COUNT; i++) {
        union { float f; uint32_t u; } v = {a[i]};
        uint32_t sign = v.u >> 16 & 0x8000, magnitude = v.u & 0x7fffffff;
        uint32_t rounded = (magnitude + 0xfff + (magnitude >> 13 & 1)) >> 13;
        o[i] = sign | (magnitude ? rounded - (112 << 10) : 0);
    }
}
LOOP from_half(float *restrict o, const half *restrict a) {
    for (int i = 0; i < COUNT; i++) {
        uint32_t magnitude = a[i] & 0x7fff;
        union { uint32_t u; float f; } v = {
            (uint32_t)(a[i] & 0x8000) << 16 |
            (magnitude ? (magnitude << 13) + (112u << 23) : 0)};
        o[i] = v.f;
    }
}
#endif

static half h16[COUNT];

static int out(const void *data, unsigned long size) {
    return write(1, data, size) != (long)size;
}

int main(void) {
    uint64_t x = seed;
    for (int i = 0; i < COUNT; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        a16[i] = x % 1200 - 300;
        b16[i] = x >> 16;
        a32[i] = (int32_t)(x >> 8) >> (x % 16);
        a8[i] = x >> 24;
        b8[i] = x >> 40;
        f32[i] = (int16_t)(x >> 32) / 16.0f;
        o32[i] = x >> 33;
    }
    uint32_t sum;
    int failed = 0;
    clamp_bytes(o8, a16);
    failed |= out(o8, sizeof o8);
    clamp_halves(o16, a32);
    failed |= out(o16, sizeof o16);
    clamp_unsigned(o8, (const uint16_t *)b16);
    failed |= out(o8, sizeof o8);
    difference(&sum, a8, b8);
    failed |= out(&sum, sizeof sum);
    distances(o8, (const int8_t *)a8, (const int8_t *)b8);
    failed |= out(o8, sizeof o8);
    rounded_average(o8, a8, b8);
    failed |= out(o8, sizeof o8);
    average(o16, a16, b16);
    failed |= out(o16, sizeof o16);
    saturating_difference(o8, a8, b8);
    failed |= out(o8, sizeof o8);
    by_element(o32, a16, b16 + 7);
    by_element(o32, b16, a16 + 5);
    failed |= out(o32, sizeof o32);
    scale(of32, f32, f32[3]);
    failed |= out(of32, sizeof of32);
    round_shift(o8, b16);
    failed |= out(o8, sizeof o8);
    to_half(h16, f32);
    failed |= out(h16, sizeof h16);
    from_half(of32, h16);
    failed |= out(of32, sizeof of32);
    return failed;
}
