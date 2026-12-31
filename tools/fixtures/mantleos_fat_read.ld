ENTRY(_start)
PHDRS {
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
    note PT_NOTE FLAGS(4);
}
SECTIONS {
    . = 0x04000000;
    .text : { *(.text*) *(.rodata*) } :text
    .note.ubmeta : { *(.note.ubmeta) } :text :note
    . = 0x04100000;
    .data : { *(.data*) } :data
    /DISCARD/ : { *(.note.GNU-stack) *(.comment) *(.eh_frame*) }
}
