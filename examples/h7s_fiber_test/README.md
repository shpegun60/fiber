# h7s_fiber_test

The STM32CubeIDE project used to run and validate fiber on a NUCLEO-H7S3L8
(STM32H7S3L8, Cortex-M7). It is kept here as it stood on the bench on
2026-12-08, taken from the local working copy.

To build it, place this repository at `Boot/app_core/fiber`. In the original
project the fiber repository was checked out there. Then open the project in
STM32CubeIDE. Build folders (`Debug*`, `Release`) are not included.

The measurements the H7 documents refer to (`H7_RUNTIME_VALIDATION.md`,
`FREERTOS_ASM_PARITY.md`) were made with this project. Their raw output folders
were not kept.
