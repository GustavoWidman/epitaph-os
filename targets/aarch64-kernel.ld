ENTRY(_start)

KERNEL_VIRT_BASE = 0xffffffff80000000;

PHDRS
{
  text PT_LOAD FLAGS(5);
  rodata PT_LOAD FLAGS(4);
  data PT_LOAD FLAGS(6);
  names PT_LOAD FLAGS(4);
  note PT_NOTE FLAGS(4);
}

SECTIONS
{
  . = KERNEL_VIRT_BASE;

  .text : ALIGN(4K) {
    __text_start = .;
    /* The routines that copy, clear and compare memory, all in one page: an
     * emulator that translates code by the page runs a loop that crosses
     * into the next one much slower. */
    *(.text.memory)
    __text_memory_end = .;
    *(.text .text.*)
    __text_end = .;
  } :text

  ASSERT(__text_memory_end > __text_start, "no memory routines in .text.memory")
  ASSERT(__text_memory_end - __text_start <= 4K, "the memory routines take more than a page")

  .rodata : ALIGN(4K) {
    *(.rodata .rodata.*)
    *(.data.rel.ro .data.rel.ro.*)
    *(.got .got.*)
  } :rodata

  /* What /sys/kernel/notes gives. The file has a header for them too, as the
   * build ID tells whether a file is that of the running kernel. */
  .notes : ALIGN(4) {
    __notes_start = .;
    KEEP(*(.note.gnu.build-id))
    KEEP(*(.note.Linux))
    __notes_end = .;
  } :rodata :note

  .note.epitaph : ALIGN(4) {
    KEEP(*(.note.epitaph))
  } :rodata :note

  .data : ALIGN(4K) {
    *(.data .data.*)
  } :data

  .bss : ALIGN(4K) {
    *(.bss .bss.*)
    *(COMMON)
  } :data

  /* What /proc/kallsyms gives. The names are known once the kernel is linked,
   * so xtask puts them here, behind all else. This says that there are none. */
  .names : ALIGN(4K) {
    __names_start = .;
    LONG(0)
  } :names

  /DISCARD/ : {
    *(.eh_frame .eh_frame_hdr .note .note.*)
  }
}
