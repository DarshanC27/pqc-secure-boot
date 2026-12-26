SECTIONS { . = 0x08040020; .text : { *(.text.start) *(.text*) *(.rodata*) . = ALIGN(4); } /DISCARD/ : { *(.comment) *(.ARM*) } }
