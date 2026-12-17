// Check each bit of a scalar result and both halves of a packed sum.
typedef unsigned char bytes __attribute__((vector_size(16)));
extern long write(int, const void *, unsigned long);
static volatile double x = 3.5, y = -4.0;
static volatile float a = 1.25f, b = 2.5f;
static volatile bytes left = {255, 13, 19, 55, 79, 0, 254, 33, 5, 67, 19, 99, 5, 2, 4, 70};
static volatile bytes right = {1, 200, 22, 11, 19, 231, 21, 10, 91, 12, 201, 57, 91, 9, 4, 15};
int main(void) {
    double result = (x + y) * y;
    float quotient = a / b;
    bytes sum = left + right;
    if (result != 2.0 || quotient != 0.5f) return 1;
    return write(1, &result, 8) != 8 || write(1, &quotient, 4) != 4 ||
           write(1, &sum, 16) != 16;
}
