// The ELF image of the vDSO: a shared object with no relocations, laid out
// at virtual address 0, that the kernel copies into a page of its own. The
// architecture's file defines VDSO_MACHINE, VDSO_VERSION_HASH, the macros
// vdso_version_name and vdso_each_symbol, and the functions, which come
// VDSO_APART bytes later than they could; the data page sits in the page
// before the image, at vdso_image_start - 4096.

.set .Lvdso_symbols, 1
.macro vdso_count name, function
    .set .Lvdso_symbols, .Lvdso_symbols + 1
.endm
vdso_each_symbol vdso_count

    .pushsection .rodata.vdso, "a"
    .balign 4096
    .global vdso_image_start
vdso_image_start:
    // Elf64_Ehdr
    .byte 0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0  // \x7fELF, 64-bit, little-endian
    .quad 0
    .short 3                                // ET_DYN
    .short VDSO_MACHINE
    .long 1
    .quad 0                                 // e_entry
    .quad .Lvdso_phdrs - vdso_image_start
    .quad 0                                 // e_shoff
    .long 0
    .short 64, 56, 2, 64, 0, 0

.Lvdso_phdrs:
    // PT_LOAD of the whole image, readable and executable.
    .long 1, 5
    .quad 0, 0, 0
    .quad vdso_image_end - vdso_image_start
    .quad vdso_image_end - vdso_image_start
    .quad 4096
    // PT_DYNAMIC
    .long 2, 4
    .quad .Lvdso_dynamic - vdso_image_start
    .quad .Lvdso_dynamic - vdso_image_start
    .quad .Lvdso_dynamic - vdso_image_start
    .quad .Lvdso_dynamic_end - .Lvdso_dynamic
    .quad .Lvdso_dynamic_end - .Lvdso_dynamic
    .quad 8

    // DT_HASH with one bucket that chains every symbol, last to first.
    .balign 4
.Lvdso_hash:
    .long 1, .Lvdso_symbols
    .long .Lvdso_symbols - 1
    .long 0
.set .Lvdso_chain, 0
.macro vdso_chain name, function
    .long .Lvdso_chain
    .set .Lvdso_chain, .Lvdso_chain + 1
.endm
vdso_each_symbol vdso_chain

    .balign 8
.Lvdso_dynsym:
    .quad 0, 0, 0
.macro vdso_symbol name, function
    .long .Lvdso_name_\name - .Lvdso_dynstr
    .byte 0x12                              // STB_GLOBAL, STT_FUNC
    .byte 0
    .short 1
    .quad \function - vdso_image_start
    .quad 0
.endm
vdso_each_symbol vdso_symbol
.Lvdso_dynsym_end:

.Lvdso_dynstr:
    .byte 0
.macro vdso_string name, function
.Lvdso_name_\name:
    .asciz "\name"
.endm
vdso_each_symbol vdso_string
.Lvdso_soname:
    .asciz "linux-vdso.so.1"
.Lvdso_version:
    vdso_version_name
.Lvdso_dynstr_end:

    // DT_VERSYM: every symbol but the null one is in version 2.
    .balign 2
.Lvdso_versym:
    .short 0
.macro vdso_versym name, function
    .short 2
.endm
vdso_each_symbol vdso_versym

    // DT_VERDEF: the object itself, then the version its symbols carry.
    .balign 4
.Lvdso_verdef:
    .short 1, 1, 1, 1                       // VER_FLG_BASE, index 1
    .long 0x0deebfa1                        // elf_hash("linux-vdso.so.1")
    .long 20, 28
    .long .Lvdso_soname - .Lvdso_dynstr, 0
    .short 1, 0, 2, 1                       // index 2
    .long VDSO_VERSION_HASH
    .long 20, 0
    .long .Lvdso_version - .Lvdso_dynstr, 0

    .balign 8
.Lvdso_dynamic:
    .quad 4, .Lvdso_hash - vdso_image_start                 // DT_HASH
    .quad 5, .Lvdso_dynstr - vdso_image_start               // DT_STRTAB
    .quad 6, .Lvdso_dynsym - vdso_image_start               // DT_SYMTAB
    .quad 10, .Lvdso_dynstr_end - .Lvdso_dynstr             // DT_STRSZ
    .quad 11, 24                                            // DT_SYMENT
    .quad 14, .Lvdso_soname - .Lvdso_dynstr                 // DT_SONAME
    .quad 0x6ffffff0, .Lvdso_versym - vdso_image_start      // DT_VERSYM
    .quad 0x6ffffffc, .Lvdso_verdef - vdso_image_start      // DT_VERDEF
    .quad 0x6ffffffd, 2                                     // DT_VERDEFNUM
    .quad 0, 0
.Lvdso_dynamic_end:

    .skip VDSO_APART
    .balign 16
