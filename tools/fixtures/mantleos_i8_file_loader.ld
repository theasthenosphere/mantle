/* One read/execute load and a native ABI note, within the guest window. */
PHDRS
{
    image PT_LOAD FLAGS(5);
    abi PT_NOTE FLAGS(4);
}
SECTIONS
{
    . = 0x04000000;
    .note.ubmeta : ALIGN(4) { *(.note.ubmeta) } :image :abi
    .text : ALIGN(16) { *(.text .text.*) } :image
    /DISCARD/ : { *(*) }
}
ENTRY(_start)
