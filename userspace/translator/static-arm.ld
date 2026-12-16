/* musl's static crt1 references the weak _DYNAMIC symbol with ADRP.
 * Zero is out of reach at this image base. Supply an empty table
 * terminated by DT_NULL within the same read-only segment. */
SECTIONS {
    .empty_dynamic : ALIGN(8) {
        PROVIDE_HIDDEN(_DYNAMIC = .);
        QUAD(0)
        QUAD(0)
    }
} INSERT AFTER .rodata;
