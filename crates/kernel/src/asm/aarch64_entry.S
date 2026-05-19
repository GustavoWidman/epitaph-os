.global _start
.extern arch_entry

.text
_start:
    bl arch_entry
1:
    wfe
    b 1b
