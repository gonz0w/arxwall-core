/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_RUNTIME_SEAL_H
#define ARX_GUARDIAN_RUNTIME_SEAL_H

enum arx_guardian_runtime_material {
    ARX_SEAL_COMPILER, ARX_SEAL_VERIFIER, ARX_SEAL_CERT, ARX_SEAL_KEY
};

int arx_guardian_runtime_seal_acquire(void);
int arx_guardian_runtime_material(enum arx_guardian_runtime_material, int);

#endif
