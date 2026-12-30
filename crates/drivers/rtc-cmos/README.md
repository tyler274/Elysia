# elysia-rtc-cmos

Pure-safe `#![no_std]` `#![forbid(unsafe_code)]` MC146818 CMOS real-time clock
decoder, update-in-progress / double-read stability poller, and Gregorian
civil-to-Unix-epoch converter for Elysia `x86_64` guests (`DAB-3486`).

## Design

- Zero external dependencies and zero `unsafe` code.
- Supports both BCD and binary register modes (`Status Register B` bit 2),
  12-hour (`AM`/`PM`) and 24-hour modes (`Status Register B` bit 1), and the
  optional ACPI/PC century register (`0x32`).
- Fails closed (returns `None`) on all-ones floating-bus reads (`0xFF`, e.g.,
  RTC-less Firecracker microVMs), invalid BCD nibbles, out-of-range calendar
  fields, `UIP` spin exhaustion, or unstable consecutive reads so the kernel
  preserves its built-in epoch fallback cleanly.
- Includes host unit tests and zero-`kani::assume` Kani proof harnesses.
