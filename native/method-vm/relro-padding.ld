/* Keep the final RELRO page backed by PT_LOAD even with NDK25's LLD 14.
 * Padding the real section preserves RELRO and both 4KB/16KB loadability. */
SECTIONS {
    .data.rel.ro : {
        *(.data.rel.ro .data.rel.ro.*)
        . = ALIGN(CONSTANT(COMMONPAGESIZE));
    }
}
INSERT AFTER .got.plt;
