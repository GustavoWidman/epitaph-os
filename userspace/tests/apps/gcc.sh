# Exercise the compiler driver, compiler, assembler, linker and result.
. /libexec/apps/setup.sh
printf '%s\n' 'int main(void) { return 6*7 != 42; }' >/tmp/answer.c
gcc -O2 /tmp/answer.c -o /tmp/answer
/tmp/answer
