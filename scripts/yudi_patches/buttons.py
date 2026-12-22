"""Board-level (yudi / SM8475) physical Volume & Power button patches for ButtonProbe.cpp.

On SM8475 (PMK8350 PON + PM8350 GPIO6), SPMI APIDs (pon=407, gpio=434) and PDC v2.7 (0x20700)
configure cleanly (st=3), but SPI 481 may not fire if apss-shared-spi-cfg (0x174000f0) masks
PDC pin 1. Adding a lightweight 30 ms deadline poll fallback inside buttonsThread guarantees
instant Power / Volume Up / Volume Down response alongside the IRQ path with <0.1% CPU.
"""

BTN_REPLS = [
    (
        '        } else {\n'
        '            assert_wait((event_t)&gEvents, THREAD_UNINT);\n'
        '        }',
        '        } else {\n'
        '            uint64_t pollDelta = 0;\n'
        '            nanoseconds_to_absolutetime(30ull * NSEC_PER_MSEC, &pollDelta);\n'
        '            assert_wait_deadline((event_t)&gEvents, THREAD_UNINT, mach_absolute_time() + pollDelta);\n'
        '        }',
    ),
]
