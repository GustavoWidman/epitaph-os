// SHF_ALLOC and SHF_GNU_RETAIN keep the note in a PT_NOTE through --gc-sections.
.section .note.epitaph,"aR",%note
.balign 4
.long 8, 4, 1
.asciz "Epitaph"
.long 1
