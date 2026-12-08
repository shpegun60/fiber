/* Executable two-owner fixture, not a production Fiber configuration. */
#include "../cm33f_secure_manifest/FreeRTOSConfig.h"
#undef secureconfigTOTAL_HEAP_SIZE
#define secureconfigTOTAL_HEAP_SIZE 8192U
#undef secureconfigMAX_SECURE_CONTEXTS
#define secureconfigMAX_SECURE_CONTEXTS 2U
#undef configASSERT
extern void fixture_assert_failed(unsigned int line);
#define configASSERT(value) do { if (!(value)) { fixture_assert_failed(__LINE__); } } while (0)
