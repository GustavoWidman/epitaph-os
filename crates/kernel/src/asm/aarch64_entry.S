.global _start
.extern arch_entry

.text
_start:
    b arch_entry
