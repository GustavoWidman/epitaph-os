// Exercise both outcomes of compare-exchange and the returned old value.
extern long write(int, const void *, unsigned long);

static unsigned long value = 19;
int main(void) {
    unsigned long result[9], expected = 1;
    result[0] = __atomic_fetch_add(&value, 23, __ATOMIC_SEQ_CST);
    result[1] = __atomic_compare_exchange_n(&value, &expected, 9, 0,
                                             __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    result[2] = expected;
    result[3] = __atomic_compare_exchange_n(&value, &expected, 9, 0,
                                             __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    result[4] = __atomic_exchange_n(&value, 7, __ATOMIC_SEQ_CST);
    result[5] = __atomic_load_n(&value, __ATOMIC_ACQUIRE);
    result[6] = __atomic_fetch_or(&value, 8, __ATOMIC_SEQ_CST);
    result[7] = __atomic_fetch_and(&value, 6, __ATOMIC_SEQ_CST);
    result[8] = __atomic_fetch_xor(&value, 1, __ATOMIC_SEQ_CST);
    return write(1, result, sizeof result) != sizeof result;
}
