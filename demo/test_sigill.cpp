#include <cstdint>
#include <cstdio>
#include <cstring>

#ifdef USE_AVX2
#include <immintrin.h>
#endif

__declspec(noinline) int leaky_avx2_sum(const int* a, const int* b)
{
#ifdef USE_AVX2
    __m256i va = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(a));
    __m256i vb = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b));
    __m256i vc = _mm256_add_epi32(va, vb);
    int out[8];
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out), vc);
    return out[0] + out[7];
#else
    return (a[0] + b[0]) + (a[7] + b[7]);
#endif
}

__declspec(noinline) uint64_t leaky_bmi2_pdep(uint64_t val, uint64_t mask)
{
#ifdef USE_AVX2
    return _pdep_u64(val, mask);
#else
    uint64_t res = 0;
    uint64_t bit = 1;
    while (mask) {
        uint64_t lowest = mask & (0ULL - mask);
        if (val & bit) res |= lowest;
        mask ^= lowest;
        bit <<= 1;
    }
    return res;
#endif
}

__declspec(noinline) float leaky_fma_dot(float a, float b, float c)
{
#ifdef USE_AVX2
    __m128 va = _mm_set_ss(a);
    __m128 vb = _mm_set_ss(b);
    __m128 vc = _mm_set_ss(c);
    return _mm_cvtss_f32(_mm_fmadd_ss(va, vb, vc));
#else
    return a * b + c;
#endif
}

int main(int argc, char** argv)
{
    volatile int a[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    volatile int b[8] = {10, 20, 30, 40, 50, 60, 70, 80};
    volatile uint64_t v = 0b10110;
    volatile uint64_t m = 0x5555;
    volatile float x = 1.5f, y = 2.0f, z = 3.0f;

    bool do_crash = (argc > 1 && std::strcmp(argv[1], "--crash") == 0);
    if (!do_crash) {
        std::puts("OK! (Run with --crash to actually execute AVX2/BMI2/FMA paths.)");
        return 0;
    }

    int s = leaky_avx2_sum(const_cast<const int*>(a), const_cast<const int*>(b));
    uint64_t p = leaky_bmi2_pdep(v, m);
    float d = leaky_fma_dot(x, y, z);
    std::printf("sum=%d pdep=%llu dot=%.2f\n", s, static_cast<unsigned long long>(p), d);
    return 0;
}