/* No unwinder or dynamic startup. In particular the compiler runtime's
 * constructors for optional Arm instructions have no C library to query.
 * Its atomics use the baseline exclusive loop with the zero-initialized flag. */
SECTIONS {
  /DISCARD/ : { *(.init_array*) *(.eh_frame*) *(.gcc_except_table*) *(.data.DW.ref.rust_eh_personality) }
} INSERT AFTER .text;
